# 6가지 탐지를 실행해 점수, 유형, 우선순위를 붙이고 data/detections.json으로 저장한다

import json
from advanced_detection import match_ioc, detect_unauthorized_access, detect_offboarded_access
from scoring import calculate_risk_score
from login_detection import detect_offhour_login, detect_bruteforce, detect_bruteforce_ip, detect_bruteforce_fast, detect_login_injection
from datetime import datetime
from traffic_detection import detect_repeated_deny

# 읽을 파일, 저장할 파일 경로
EVENT_TYPES_PATH = "config/event_types.json"
IMPACT_SCOPE = "single_user"
LOG_PATH = "data/normalized_events.json"
THREAT_INTEL_PATH = "config/threat_intel.json"
RISK_WEIGHTS_PATH = "config/risk_weights.json"
PRIORITY_LEVELS_PATH = "config/priority_levels.json"
DETECTIONS_PATH = "data/detections.json"
ROLES_PATH = "config/roles.json"
USER_ROLES_PATH = "config/user_roles.json"
OFFBOARDED_USERS_PATH = "config/offboarded_users.json"
THRESHOLDS_PATH = "config/detection_thresholds.json"
RUNTIME_PATH = "config/runtime.json"
NOW_TIME = "2026-10-26 02:14:50"
DENY_NOW_TIME = "2026-10-26 02:17:10"

# 탐지 이름으로 사건 종류를 찾는다 (표에 없으면 UNKNOWN)
def classify_event_type(rule, event_types):

    return event_types.get(rule, "UNKNOWN")


# 점수에 맞는 우선순위(HIGH, MEDIUM, LOW)를 찾는다
def classify_priority(score, priority_levels):

    for level in priority_levels:
        if level["min"] <= score:
            return level["priority"]


# 로그 한 줄과 계산한 값들로 탐지 결과 한 덩어리를 만든다
def build_detection(event_number, log, rule, event_type, risk_score, priority):

    detection = {
        "event_id": f"EVT-{event_number:03d}",
        "detected_at": log["time"],
        "rule": rule,
        "event_type": event_type,
        "user": log["user"],
        "src_ip": log["src_ip"],
        "risk_score": risk_score,
        "priority": priority,
        "asset": log["source"],
        "impact_scope": IMPACT_SCOPE,
        "evidence": [log["time"]]
    }

    return detection


# 실행 부분
if __name__ == "__main__":

    # 로그와 설정 파일 읽기
    with open(LOG_PATH, "r", encoding="utf-8") as f:
        logs = json.load(f)

    with open(THREAT_INTEL_PATH, "r", encoding="utf-8") as f:
        ip_list = json.load(f)
        ip_list = ip_list["ips"]

    with open(RISK_WEIGHTS_PATH, "r", encoding="utf-8") as f:
        weights = json.load(f)
        weights = weights["weights"]

    with open(EVENT_TYPES_PATH, "r", encoding="utf-8") as f:
        event_types = json.load(f)
        event_types = event_types["event_types"]

    with open(PRIORITY_LEVELS_PATH, "r", encoding="utf-8") as f:
        priority_levels = json.load(f)
        priority_levels = priority_levels["priority_levels"]

    with open(ROLES_PATH, "r", encoding="utf-8") as f:
        roles = json.load(f)
        roles = roles["roles"]

    with open(USER_ROLES_PATH, "r", encoding="utf-8") as f:
        user_roles = json.load(f)
        user_roles = user_roles["user_roles"]

    from hr_source import load_offboarded_users
    offboarded_users = load_offboarded_users()

    # 탐지 기준 숫자 읽기
    with open(THRESHOLDS_PATH, "r", encoding="utf-8") as f:
        detect_thresholds = json.load(f)
        bruteforce = detect_thresholds["bruteforce"]
        bruteforce_threshold = bruteforce["threshold"]
        bruteforce_window_minutes = bruteforce["window_minutes"]
        # 출발지 IP 기준 로그인 실패 반복 (없으면 계정 기준 값을 기본으로 사용)
        ip_bruteforce = detect_thresholds.get("ip_bruteforce", bruteforce)
        ip_bruteforce_threshold = ip_bruteforce["threshold"]
        ip_bruteforce_window_minutes = ip_bruteforce["window_minutes"]
        # 고속(초 단위) 로그인 실패 (없으면 5초/5회 기본)
        bruteforce_fast = detect_thresholds.get("bruteforce_fast", {"threshold": bruteforce_threshold, "window_seconds": 5})
        bruteforce_fast_threshold = bruteforce_fast["threshold"]
        bruteforce_fast_window_seconds = bruteforce_fast.get("window_seconds", 5)
        # 로그인 아이디 인젝션 (아이디에 섞이면 막을 문자 종류와 최소 개수)
        login_injection_cfg = detect_thresholds.get("login_injection", {"tokens": ["'", "#", "--"], "min_hits": 2})
        login_injection_tokens = login_injection_cfg.get("tokens", ["'", "#", "--"])
        login_injection_min_hits = login_injection_cfg.get("min_hits", 2)
        repeated_deny = detect_thresholds["repeated_deny"]
        repeated_deny_threshold = repeated_deny["threshold"]
        repeated_deny_window_minutes = repeated_deny["window_minutes"]
        work_hours = detect_thresholds["work_hours"]
        work_start = work_hours["start"]
        work_end = work_hours["end"]
        offhour_exception_users = detect_thresholds["offhour_exception_users"]

    # 실행 방식 읽기 (sample은 샘플 로그에 맞춘 고정 시각, live는 지금 시각)
    with open(RUNTIME_PATH, "r", encoding="utf-8") as f:
        runtime = json.load(f)
        time_mode = runtime["time_mode"]

    if time_mode == "live":
        now = datetime.now()
        deny_now = now
    else:
        now = datetime.strptime(NOW_TIME, "%Y-%m-%d %H:%M:%S")
        deny_now = datetime.strptime(DENY_NOW_TIME, "%Y-%m-%d %H:%M:%S")

    # 로그에 나오는 사용자 목록 만들기 ("-"는 제외)
    user_set = set()
    for log in logs:
        if log["user"] != "-":
            user_set.add(log["user"])

    # 로그에 나오는 IP 목록 만들기        
    ip_set = set()
    for log in logs:
        ip_set.add(log["src_ip"])

    # 탐지 결과 상자와 번호 세는 변수
    detections = []
    event_number = 0

    # 로그 한 줄씩 보는 탐지
    for log in logs:
        matched_rules = []
        # 블랙리스트 IP 접근
        if match_ioc(log, ip_list):
            matched_rules.append("ioc_match")

        # 비인가 접근 (사용자 있고 성공한 로그만)
        if log["user"] != "-" and log["result"] == "success" and detect_unauthorized_access(log,user_roles,roles):
            matched_rules.append("unauthorized_access")

        # 퇴사자 접근 (명단의 사람을 한 명씩 확인)
        for person in offboarded_users:
            if log["result"] == "success" and detect_offboarded_access(log, person):
                matched_rules.append("offboarded_access")
        
        # 로그인 아이디 인젝션 (제출한 로그인 입력값에 ' # -- 중 2종류 이상이면 차단)
        # 공격 입력값은 정규화 때 detail의 "입력:" 뒤에 담긴다 (user는 정규화된 계정명이라 깨끗함)
        login_id_input = log["user"]
        detail_text = log.get("detail", "")
        if "입력:" in detail_text:
            login_id_input = detail_text.split("입력:", 1)[1]
        if (log["action"] == "login" or log["action"] == "admin_login") and detect_login_injection(login_id_input, login_injection_tokens, login_injection_min_hits):
            matched_rules.append("login_injection")

        # 업무시간 외 로그인 (로그인 성공만, 예외 사용자는 제외)
        if (log["action"] == "login" or log["action"] == "admin_login") and log["result"] == "success" and log["user"] not in offhour_exception_users and detect_offhour_login(log, work_start, work_end):
            matched_rules.append("offhour_login")

        # 같은 원본 로그에 일치한 규칙만 한 번씩 합산한다.
        matched_rules = list(dict.fromkeys(matched_rules))
        if matched_rules:
            event_number += 1
            rule = max(matched_rules, key=lambda name: weights.get(name, 0))
            event_type = classify_event_type(rule, event_types)
            risk_score = calculate_risk_score(matched_rules, weights)
            priority = classify_priority(risk_score, priority_levels)
            detection = build_detection(event_number, log, rule, event_type, risk_score, priority)
            detection["matched_rules"] = matched_rules
            detections.append(detection)

    # 사용자별로 로그인 실패 반복 확인 (고속 봇이면 100점, 걸리면 느린 25점은 숨긴다)
    for user in user_set:
        last_fail_log = None
        for log in logs:
            if log["user"] == user and (log["action"] == "login" or log["action"] == "admin_login") and log["result"] == "fail":
                last_fail_log = log

        if detect_bruteforce_fast(logs, user, bruteforce_fast_threshold, bruteforce_fast_window_seconds, now):
            event_number += 1
            rule = "login_bruteforce_fast"
            event_type = classify_event_type(rule, event_types)
            risk_score = calculate_risk_score([rule], weights)
            priority = classify_priority(risk_score, priority_levels)
            detection = build_detection(event_number, last_fail_log, rule, event_type,risk_score,priority)
            detections.append(detection)
        elif detect_bruteforce(logs, user, bruteforce_threshold, bruteforce_window_minutes, now):
            event_number += 1
            rule = "login_bruteforce"
            event_type = classify_event_type(rule, event_types)
            risk_score = calculate_risk_score([rule], weights)
            priority = classify_priority(risk_score, priority_levels)
            detection = build_detection(event_number, last_fail_log, rule, event_type,risk_score,priority)
            detections.append(detection)

    # 출발지 IP별로 로그인 실패 반복 확인 (계정이 달라도 같은 IP면 묶는다)
    for ip in ip_set:
        if detect_bruteforce_ip(logs, ip, ip_bruteforce_threshold, ip_bruteforce_window_minutes, now):
            last_fail_log = None
            for log in logs:
                if log["src_ip"] == ip and (log["action"] == "login" or log["action"] == "admin_login") and log["result"] == "fail":
                    last_fail_log = log

            event_number += 1
            rule = "login_bruteforce_ip"
            event_type = classify_event_type(rule, event_types)
            risk_score = calculate_risk_score([rule], weights)
            priority = classify_priority(risk_score, priority_levels)
            detection = build_detection(event_number, last_fail_log, rule, event_type,risk_score,priority)
            detections.append(detection)

    # IP별로 차단 반복 확인
    for ip in ip_set:
        if detect_repeated_deny(logs, ip, repeated_deny_threshold, repeated_deny_window_minutes, deny_now):
            last_deny_log = None
            for log in logs:
                if log["src_ip"] == ip and log["action"] == "access_denied":
                    last_deny_log = log

            event_number += 1
            rule = "repeated_deny"
            event_type = classify_event_type(rule, event_types)
            risk_score = calculate_risk_score([rule], weights)
            priority = classify_priority(risk_score, priority_levels)
            detection = build_detection(event_number, last_deny_log, rule, event_type,risk_score,priority)
            detections.append(detection)  

    # 탐지 건수 확인
    print(len(detections))

    # 결과를 파일로 저장
    with open(DETECTIONS_PATH, "w", encoding="utf-8") as f:
        json.dump(detections,
                  f,
                  indent=2,
                  ensure_ascii=False
                )

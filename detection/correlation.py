# 따로 탐지된 것들을 사용자별로 묶어, 정해진 순서로 시간 안에 일어났으면 하나의 큰 위협으로 만들어 data/detections.json에 이어 붙인다

from datetime import datetime, timedelta
from classify import calculate_risk_score, classify_priority, classify_event_type
import json

# 읽을 파일, 저장할 파일 경로 (탐지 결과 파일에 상관분석 결과를 이어 붙인다)
DETECTIONS_PATH = "data/detections.json"
RISK_WEIGHTS_PATH = "config/risk_weights.json"
EVENT_TYPES_PATH = "config/event_types.json"
PRIORITY_LEVELS_PATH = "config/priority_levels.json"
CORRELATION_RULES_PATH = "config/correlation_rules.json"

# 탐지를 사용자별로 묶는다 ("-"는 제외)
def group_by_user(detections):

    grouped = {}

    for detection in detections:
        if detection["user"] == "-":
            continue

        if detection["user"] not in grouped:
            grouped[detection["user"]] = []

        grouped[detection["user"]].append(detection)

    return grouped

# 탐지를 시간순으로 정렬한다
def sort_by_time(detections):

    return sorted(detections,key = lambda detection: detection["detected_at"])

# 정해진 룰이 순서대로 나왔는지 찾는다 (못 찾으면 None)
def find_chain(user_detections, chain_rules, window_minutes=30):

    found = []
    index = 0

    for detection in user_detections:
        matched_rules = detection.get("matched_rules") or [detection["rule"]]
        if chain_rules[index] in matched_rules:
            # 상관분석은 대표 규칙 대신 실제로 일치한 체인 규칙을 사용한다.
            matched = dict(detection)
            matched["rule"] = chain_rules[index]
            found.append(matched)
            index += 1

        if index == len(chain_rules):
            break

    if index == len(chain_rules):
        return found
    else:
        return None

# 체인의 처음과 마지막이 정해진 시간(분) 안인지 확인한다
def within_window(chain, window_minutes=30):

    first_time = chain[0]["detected_at"]
    first_time = datetime.strptime(first_time, "%Y-%m-%d %H:%M:%S")
    last_time = chain[-1]["detected_at"]
    last_time = datetime.strptime(last_time, "%Y-%m-%d %H:%M:%S")

    if (last_time - first_time) <= timedelta(minutes=window_minutes):
        return True

    return False

# 체인을 합쳐서 탐지 결과 한 덩어리를 만든다
def build_correlated(chain, event_number, weights, event_types, priority_levels):

    # 체인에 든 룰 이름 모으기
    rules = []

    for detection in chain:
        rules.append(detection["rule"])

    # 룰 점수를 합쳐 점수와 우선순위 정하기
    risk_score = calculate_risk_score(rules, weights)
    priority = classify_priority(risk_score, priority_levels)

    # 증거는 체인에 든 탐지들의 시간
    evidence = []

    for detection in chain:
        evidence.append(detection["detected_at"])

    # 시간, 사용자, IP, 자산은 체인의 마지막 탐지 값을 쓴다
    a = {
        "event_id": f"EVT-{event_number:03d}",
        "detected_at": chain[-1]["detected_at"],
        "rule": "correlated_attack",
        "event_type": event_types["correlated_attack"],
        "user": chain[-1]["user"],
        "src_ip": chain[-1]["src_ip"],
        "risk_score": risk_score,
        "priority": priority,
        "asset": chain[-1]["asset"],
        "impact_scope": chain[-1]["impact_scope"],
        "evidence": evidence
    }

    return a

# 실행 부분
if __name__ == "__main__":

    # 탐지 결과와 설정 파일 읽기
    with open(DETECTIONS_PATH, "r", encoding="utf-8") as f:
        detections = json.load(f)

    # 이미 붙어 있는 상관분석 결과는 빼고 시작 (다시 실행해도 중복되지 않게)
    base_detections = []

    for detection in detections:
        if detection["rule"] != "correlated_attack":
            base_detections.append(detection)

    with open(RISK_WEIGHTS_PATH, "r", encoding="utf-8") as f:
        weights = json.load(f)
        weights = weights["weights"]

    with open(EVENT_TYPES_PATH, "r", encoding="utf-8") as f:
        event_types = json.load(f)
        event_types = event_types["event_types"]

    with open(PRIORITY_LEVELS_PATH, "r", encoding="utf-8") as f:
        priority_levels = json.load(f)
        priority_levels = priority_levels["priority_levels"]

    with open(CORRELATION_RULES_PATH, "r", encoding="utf-8") as f:
        chains = json.load(f)
        chains = chains["chains"]

    # 사용자별로 묶고, 탐지 번호는 7단계 번호 다음부터 이어 붙인다
    grouped = group_by_user(base_detections)
    correlated = []
    event_number = len(base_detections)

    # 사용자 한 명씩, 체인 정의 하나씩 확인
    for user, user_detections in grouped.items():
        sorted_detections = sort_by_time(user_detections)

        for chain_def in chains:
            chain = find_chain(sorted_detections, chain_def["rules"], chain_def["window_minutes"])
            # 순서대로 찾았고 시간 안이면 상관분석 탐지 만들기
            if chain is not None and within_window(chain, chain_def["window_minutes"]):
                event_number += 1
                correlated_detection = build_correlated(chain, event_number, weights, event_types, priority_levels)
                correlated.append(correlated_detection)

    # 탐지 결과 뒤에 상관분석 결과를 붙여 파일로 저장
    with open(DETECTIONS_PATH, "w", encoding="utf-8") as f:
        json.dump(base_detections + correlated, f, indent=2, ensure_ascii=False)

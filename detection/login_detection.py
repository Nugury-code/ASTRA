# 로그인 실패 반복과 업무시간 외 로그인을 탐지한다

from datetime import datetime, timedelta
import json

# 파일과 설정파일, 원하는 시간 지정
CONFIG_PATH = "config/detection_thresholds.json"
LOG_PATH = "data/normalized_events.json"
NOW_TIME = "2026-10-26 02:14:50"

# 같은 user가 일정 시간 동안 로그인 실패(FAIL)가 몇 번 발생했는지 세는 함수
def detect_bruteforce(logs, user, threshold=5, window_minutes=10, now=None):

    # 시간을 넣지 않으면 현재 시각을 사용함
    if now is None:
        now = datetime.now()
    end_time = now
    start_time = end_time - timedelta(minutes=window_minutes)

    failed_count = 0

    for log in logs:

        if log["user"] != user:
            continue

        if (log["action"] != "login" and log["action"] != "admin_login") or log["result"] != "fail":
            continue

        log_time = datetime.strptime(
            log["time"],
            "%Y-%m-%d %H:%M:%S"
        )

        if start_time <= log_time <= end_time:
            failed_count += 1

    if failed_count >= threshold:
        return True

    return False

# 같은 출발지 IP(src_ip)가 일정 시간 동안 로그인 실패(FAIL)를 몇 번 했는지 센다
# (계정명이 서로 달라도 IP로 묶는다 → 크리덴셜 스터핑/스프레이 탐지)
def detect_bruteforce_ip(logs, src_ip, threshold=5, window_minutes=10, now=None, min_accounts=2):

    # 시간을 넣지 않으면 현재 시각을 사용함
    if now is None:
        now = datetime.now()
    end_time = now
    start_time = end_time - timedelta(minutes=window_minutes)

    failed_count = 0
    users = set()

    for log in logs:

        if log["src_ip"] != src_ip:
            continue

        if (log["action"] != "login" and log["action"] != "admin_login") or log["result"] != "fail":
            continue

        log_time = datetime.strptime(
            log["time"],
            "%Y-%m-%d %H:%M:%S"
        )

        if start_time <= log_time <= end_time:
            failed_count += 1
            if log["user"] != "-":
                users.add(log["user"])

    # 횟수 조건 + 서로 다른 계정이 min_accounts개 이상일 때만 (크리덴셜 스터핑/스프레이)
    # 같은 계정 단독 무차별 대입은 login_bruteforce 가 따로 잡으므로 여기서는 제외
    if failed_count >= threshold and len(users) >= min_accounts:
        return True

    return False


# 같은 user가 아주 짧은 시간(초) 안에 로그인 실패를 몰아서 했는지 본다 (고속 = 자동화 봇)
def detect_bruteforce_fast(logs, user, threshold=5, window_seconds=5, now=None, recent_minutes=10):

    if now is None:
        now = datetime.now()
    start_time = now - timedelta(minutes=recent_minutes)

    times = []
    for log in logs:
        if log["user"] != user:
            continue
        if (log["action"] != "login" and log["action"] != "admin_login") or log["result"] != "fail":
            continue
        t = datetime.strptime(log["time"], "%Y-%m-%d %H:%M:%S")
        if start_time <= t <= now:
            times.append(t)

    times.sort()

    # threshold개의 실패가 window_seconds 안에 몰려 있으면 고속 공격으로 본다
    for i in range(len(times) - threshold + 1):
        if (times[i + threshold - 1] - times[i]).total_seconds() <= window_seconds:
            return True

    return False


# 로그인 아이디에 인젝션 문자(' # --)가 섞여 있는지 본다
# 세 종류 중 min_hits개 이상 들어가 있으면 공격성 입력(SQL/주석 인젝션)으로 본다
def detect_login_injection(user, tokens=None, min_hits=2):

    if user is None or user == "-":
        return False
    if tokens is None:
        tokens = ["'", "#", "--"]

    hits = 0
    for tok in tokens:
        if tok in user:
            hits += 1

    return hits >= min_hits


# 업무 시간 외에 로그인 성공을 탐지하는 함수
def detect_offhour_login(log, work_start=9, work_end=18):

    log_time = datetime.strptime(
        log["time"],
        "%Y-%m-%d %H:%M:%S"
    )

    hour = log_time.hour

    if hour < work_start or hour >= work_end:
        return True

    return False

# 실행 부분
if __name__ == "__main__":

    # json 파일 읽기
    with open(LOG_PATH, "r", encoding="utf-8") as f:
        logs = json.load(f)

    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        config = json.load(f)
        threshold = config["bruteforce"]["threshold"]
        window_minutes = config["bruteforce"]["window_minutes"]
        work_start = config["work_hours"]["start"]
        work_end = config["work_hours"]["end"]

    # 원하는 시간 지정
    if NOW_TIME is not None:
        t = datetime.strptime(NOW_TIME, "%Y-%m-%d %H:%M:%S")
    else:
        t = None

    # user를 set에 담아 중복을 없앰, "-"는 제외
    user_set = set()
    for log in logs:
        if log["user"] != "-":
            user_set.add(log["user"])

    # 함수 호출
    for user in user_set:
        if detect_bruteforce(
            logs,
            user,
            threshold=threshold,
            window_minutes=window_minutes,
            now=t
        ):
            print("로그인 실패 반복 탐지:", user)

    # 업무시간 외 로그인 시각과 유저를 탐지
    for log in logs:
        if (log["action"] == "login" or log["action"] == "admin_login") and log["result"] == "success":
            if detect_offhour_login(log, work_start=work_start, work_end=work_end):
                print(
                    "업무시간 외 로그인 시각:", log["time"],
                    "업무시간 외 로그인 유저:", log["user"],
                    True
                )

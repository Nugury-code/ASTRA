# 같은 출발지 IP가 짧은 시간에 접근을 여러 번 차단당했는지 탐지한다

from datetime import datetime,timedelta
import json


# 파일과 설정파일, 원하는 시간 지정
CONFIG_PATH = "config/detection_thresholds.json"
LOG_PATH = "data/normalized_events.json"
NOW_TIME = "2026-10-26 02:17:10"


# 같은 src_ip에서 일정 시간 동안 접근 차단(DENY)이 몇 번 발생했는지 세는 함수
def detect_repeated_deny(logs, src_ip, threshold=5, window_minutes=10, now=None):

    # 시간을 넣지 않으면 현재 시각을 사용함
    if now is None:
        now = datetime.now()
    end_time = now
    start_time = end_time - timedelta(minutes=window_minutes)

    deny_count = 0

    for log in logs:

        if log["src_ip"] != src_ip:
            continue

        if log["action"] != "access_denied":
            continue

        log_time = datetime.strptime(
            log["time"],
            "%Y-%m-%d %H:%M:%S"
        )

        if start_time <= log_time <= end_time:
            deny_count += 1

    if deny_count >= threshold:
        return True

    return False

# 실행 부분
if __name__ == "__main__":

    # json 파일 읽기
    with open(LOG_PATH, encoding="utf-8") as f:
        logs = json.load(f)

    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        config = json.load(f)
        threshold = config["repeated_deny"]["threshold"]
        window_minutes = config["repeated_deny"]["window_minutes"]

    # 원하는 시간 지정
    if NOW_TIME is not None:
        t = datetime.strptime(NOW_TIME, "%Y-%m-%d %H:%M:%S")
    else:
        t = None

    # ip를 set에 담아 중복을 없앰
    ip_set = set()
    for log in logs:
        ip_set.add(log["src_ip"])

    # ip를 분석해 반복되는 ip를 감지
    for ip in ip_set:
        if detect_repeated_deny(
            logs,
            ip,
            threshold=threshold,
            window_minutes=window_minutes,
            now=t
        ):
            print("반복 차단 탐지:", ip)

# 비인가 접근, 퇴사자 접근, 블랙리스트 IP 접근을 탐지한다

from datetime import datetime
import json

# 로그와 설정 파일의 경로
LOG_PATH = "data/normalized_events.json"
USER_ROLES_PATH = "config/user_roles.json"
ROLES_PATH = "config/roles.json"
OFFBOARDED_PATH = "config/offboarded_users.json"
THREAT_INTEL_PATH = "config/threat_intel.json"

# 사용자의 역할에 허용되지 않은 동작이면 비인가 접근으로 판단하는 함수
def detect_unauthorized_access(log, user_roles, roles):

    user = log["user"]
    action = log["action"]
    user_role_list = user_roles.get(user,[])

    for role in user_role_list:
        if role not in roles:
            continue
        if action in roles.get(role):
            return False

    return True

# 퇴사한 사람이 퇴사일시 이후에 접근했는지 판단하는 함수
def detect_offboarded_access(log, offboarded):

    user = log["user"]
    offboarded_user = offboarded["user"]

    # 이 로그의 사용자가 이 퇴사자가 아니면 제외
    if user != offboarded_user:
        return False
    
    time = log["time"]
    # 로그 시각을 시각 형식으로 변환
    user_time = datetime.strptime(time, "%Y-%m-%d %H:%M:%S")   
    # 퇴사일시의 T를 공백으로 바꿔 시각 형식으로 변환
    offboard_time = offboarded["퇴사일시"].replace("T", " ")
    end_time = datetime.strptime(offboard_time, "%Y-%m-%d %H:%M:%S")

    # 로그 시각이 퇴사일시보다 뒤면 퇴사 후 접근
    if end_time < user_time:
        return True

    return False


# 로그의 출발지 IP가 악성 IP 목록에 있는지 판단하는 함수
def match_ioc(log,ip_list):

    src_ip = log["src_ip"]

    if src_ip in ip_list:
        return True

    return False


# 실행 부분
if __name__ == "__main__":

    # 설정 파일(역할, 사용자 역할, 퇴사자 명단) 읽기
    with open(LOG_PATH, "r", encoding="utf-8") as f:
        logs = json.load(f)

    with open(USER_ROLES_PATH, "r", encoding="utf-8") as f:
        user_roles = json.load(f)
        user_roles = user_roles["user_roles"]

    with open(ROLES_PATH, "r", encoding="utf-8") as f:
        roles = json.load(f)
        roles = roles["roles"]

    with open(OFFBOARDED_PATH, "r", encoding="utf-8") as f:
        offboarded = json.load(f)

    with open(THREAT_INTEL_PATH, "r", encoding="utf-8") as f:
        ip_list = json.load(f)
        ip_list = ip_list["ips"]

    # 비인가 접근 탐지 (성공한 로그만 확인, 사용자 없는 로그는 제외)
    for log in logs:
        if log["user"] == "-":
            continue

        if log["result"] != "success":
            continue

        if detect_unauthorized_access(log, user_roles, roles):
            print("비인가 접근 탐지:", log["time"], log["user"], log["action"])

    # 퇴사자 접근 탐지
    for log in logs:
        if log["user"] == "-":
            continue

        if log["result"] != "success":
            continue

        # 명단의 사람을 한 명씩 확인
        for person in offboarded:
            if detect_offboarded_access(log, person):
                print("퇴사자 접근 시도:", log["time"], log["user"], log["action"])

    # 블랙리스트 IP 탐지 (전체 로그 확인)
    for log in logs:
        if match_ioc(log,ip_list):
            print("블랙리스트 IP 접근 시도:", log["src_ip"], log["time"])

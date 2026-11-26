# 걸린 탐지의 가중치를 더해 위험 점수와 위험 수준을 계산한다

import json

# 가중치 표와 위험 수준 기준 파일의 경로
RISK_WEIGHTS_PATH = "config/risk_weights.json"
RISK_LEVELS_PATH = "config/risk_levels.json"

# 걸린 탐지 이름들의 가중치를 더해 위험 점수(0~100)를 계산하는 함수
def calculate_risk_score(rules, weights):

    score = 0

    for name in rules:
        score += weights.get(name, 0)

    # 점수는 100을 넘지 않게 제한
    if score > 100:
        score = 100

    return score

# 위험 점수에 맞는 위험 수준(낮음/주의/높음/심각)을 정하는 함수
def get_risk_level(score, risk_levels):

    for level in risk_levels:
        if level["min"] <= score:
            return level["level"]

# 실행 부분
if __name__ == "__main__":

    # 테스트용: 걸린 탐지 이름 (7단계에서 실제 탐지 결과로 바꾼다)
    rules = ["offhour_login"]

    # 탐지별 가중치 읽기
    with open(RISK_WEIGHTS_PATH, "r", encoding="utf-8") as f:
        weights = json.load(f)
        weights = weights["weights"]

    with open(RISK_LEVELS_PATH, "r", encoding="utf-8") as f:
        risk_levels = json.load(f)
        risk_levels = risk_levels["levels"]

    # 걸린 탐지의 가중치를 더해 위험 점수 계산
    score = calculate_risk_score(rules, weights)
    print(score)

    # 위험 점수로 위험 수준 판단
    level = get_risk_level(score, risk_levels)
    print(level)

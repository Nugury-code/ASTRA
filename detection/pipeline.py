# 정규화, 탐지, 상관분석을 순서대로 실행하고 이벤트 번호를 고정한다

import json
import os
import subprocess
import sys
from datetime import datetime


# 읽을 파일, 저장할 파일 경로
DETECTIONS_PATH = "data/detections.json"
EVENT_IDS_PATH = "data/event_ids.json"
STEPS = ["detection/normalize.py", "detection/classify.py", "detection/correlation.py"]


# 같은 탐지에는 실행할 때마다 같은 번호를 붙인다 (사용자, 룰, 시각이 같으면 같은 탐지)
def fix_event_ids(detections):

    registry = {"next": 1, "ids": {}}

    if os.path.exists(EVENT_IDS_PATH):
        with open(EVENT_IDS_PATH, "r", encoding="utf-8") as f:
            registry = json.load(f)

    for detection in detections:
        # 진행 중(윈도우) 규칙은 '사건 주체'로 묶어 한 건으로 유지한다
        # (시각으로 묶으면 공격이 이어질 때마다 새 건으로 쪼개져 중복됨)
        rule = detection["rule"]
        if rule == "login_bruteforce" or rule == "login_bruteforce_fast" or rule == "login_injection":
            key = rule + "|" + detection.get("user", "")
        elif rule == "login_bruteforce_ip" or rule == "repeated_deny":
            key = rule + "|" + detection.get("src_ip", "")
        else:
            key = detection["user"] + "|" + rule + "|" + detection["detected_at"]

        # 처음 보는 탐지면 새 번호를 준다
        if key not in registry["ids"]:
            registry["ids"][key] = "EVT-" + format(registry["next"], "03d")
            registry["next"] = registry["next"] + 1

        detection["event_id"] = registry["ids"][key]

    with open(EVENT_IDS_PATH, "w", encoding="utf-8") as f:
        json.dump(registry, f, ensure_ascii=False, indent=2)

    return detections


# 세 단계를 실행하고 결과를 돌려준다
def run_pipeline():

    # 누적 보관: 이미 쌓인 탐지를 먼저 읽어둔다 (아래 STEPS가 덮어쓰기 전에)
    stored = []
    if os.path.exists(DETECTIONS_PATH):
        try:
            with open(DETECTIONS_PATH, "r", encoding="utf-8") as f:
                stored = json.load(f)
        except Exception:
            stored = []

    for step in STEPS:
        done = subprocess.run([sys.executable, step], capture_output=True, text=True)

        # 한 단계라도 실패하면 멈추고 이유를 돌려준다
        if done.returncode != 0:
            return {"ok": False, "step": step, "error": done.stderr[-500:]}

    with open(DETECTIONS_PATH, "r", encoding="utf-8") as f:
        detections = json.load(f)

    detections = fix_event_ids(detections)

    # 누적: 기존에 쌓인 것과 event_id 기준으로 합친다 (기존 유지, 같은 id는 갱신, 새 건 추가)
    merged = {}
    for d in stored:
        if "event_id" in d:
            merged[d["event_id"]] = d
    for d in detections:
        merged[d["event_id"]] = d
    detections = list(merged.values())

    with open(DETECTIONS_PATH, "w", encoding="utf-8") as f:
        json.dump(detections, f, indent=2, ensure_ascii=False)

    return {
        "ok": True,
        "count": len(detections),
        "ran_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }


if __name__ == "__main__":

    print(run_pipeline())

# OCC 로그를 탐지용 공통 형식으로 바꿔 data/normalized_events.json에 저장한다

import os
import sys
import pandas as pd
import json


LOG_PATH = "data/occ_access_new.log"


# occ 로그 정규화
def normalize_occ(row):

    normalized = {
        "time": row["time"].replace("T"," "),
        "user": row["user"],
        "source": row["source"],
        "src_ip": row["src_ip"],
        "action": row["action"],
        "result": row["result"],
        "detail": (
            f"role={row["role"]},"
            f"target={row["target"]},"
            f"reason={row["detail"]}"
        )
    }
    return normalized

if __name__ == "__main__":

    # 로그가 아직 없거나 비어 있으면 빈 결과를 저장하고 끝낸다
    if not os.path.exists(LOG_PATH) or os.path.getsize(LOG_PATH) == 0:
        with open("data/normalized_events.json", "w", encoding="utf-8") as f:
            json.dump([], f)
        print("로그가 없습니다")
        sys.exit(0)

    # json 파일 읽기
    occ_df = pd.read_json(LOG_PATH, lines=True, dtype=False)

    # 정규화 로그 저장 리스트
    normalized_logs = []


    # occ 로그 정규화
    for index, row in occ_df.iterrows():
        normalized = normalize_occ(row)
        normalized_logs.append(normalized)


    # 정규화 결과를 DataFrame으로 확인
    normalized_df = pd.DataFrame(normalized_logs)
    print("정규화 결과")
    print(normalized_df)

    # 정규화 전 데이터 건수 확인
    occ_count = len(occ_df)


    total_original_count = occ_count


    print("정규화 전 데이터 건수")
    print("OCC:", occ_count)
    print("전체:", total_original_count)

    # json 파일로 저장
    with open("data/normalized_events.json", "w", encoding="utf-8") as f:
        json.dump(
            normalized_logs,
            f,
            ensure_ascii=False,
            indent=2
        )

    print()
    print("JSON 저장 완료")

    # 정규화 후 데이터 건수 확인
    normalized_count = len(normalized_logs)
    print()
    print("정규화 후 데이터 건수:", normalized_count)

    # 정규화 후 데이터 건수 비교
    if total_original_count == normalized_count:

        print("검증 성공: 데이터 건수가 동일합니다.")

    else:

        print("검증 실패: 데이터 건수가 다릅니다.")

#!/usr/bin/env python3
# 103 로그 서버(MariaDB astra_logs.logs)의 로그를 읽어 탐지용 OCC 로그(data/occ_access_new.log)로 저장한다.
# DB 전체를 매번 그대로 미러링하므로, 로그가 리셋되거나 새로 쌓여도 항상 최신 상태가 반영된다.
import json
import os
import sys

import pymysql

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONF = os.path.join(BASE, "config", "logdb.json")
OUT = os.path.join(BASE, "data", "occ_access_new.log")

# 탐지 파이프라인이 기대하는 OCC 필드 순서
COLS = ["time", "user", "role", "src_ip", "target", "action", "detail", "result", "source"]


def main():
    with open(CONF, encoding="utf-8") as f:
        c = json.load(f)

    conn = pymysql.connect(
        host=c["host"],
        port=c.get("port", 3306),
        user=c["user"],
        password=c["password"],
        database=c["database"],
        charset="utf8mb4",
        connect_timeout=8,
        cursorclass=pymysql.cursors.DictCursor,
    )
    try:
        table = c.get("table", "logs")
        with conn.cursor() as cur:
            cur.execute(
                "SELECT `time`,`user`,`role`,`src_ip`,`target`,`action`,"
                "`result`,`detail`,`source` FROM `" + table + "` ORDER BY id"
            )
            rows = cur.fetchall()
    finally:
        conn.close()

    # 임시 파일에 쓴 뒤 원자적으로 교체 (탐지가 읽는 중 깨진 파일을 보지 않도록)
    tmp = OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        for r in rows:
            t = r.get("time")
            # datetime -> "YYYY-MM-DDTHH:MM:SS" (OCC 로그 형식)
            if hasattr(t, "strftime"):
                r["time"] = t.strftime("%Y-%m-%dT%H:%M:%S")
            else:
                r["time"] = str(t).replace(" ", "T")
            line = {k: ("" if r.get(k) is None else r.get(k)) for k in COLS}
            f.write(json.dumps(line, ensure_ascii=False) + "\n")
    os.replace(tmp, OUT)
    print("pulled %d rows -> %s" % (len(rows), OUT))


if __name__ == "__main__":
    main()

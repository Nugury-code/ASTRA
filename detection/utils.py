# 탐지 파일들이 같이 쓰는 도구 함수 모음

# detail 안의 내용을 detail_dict에 넣는 함수
def parse_detail(detail):

    detail_dict = {}

    for item in detail.split(","):
        key, value = item.split("=", 1)
        detail_dict[key] = value

    return detail_dict

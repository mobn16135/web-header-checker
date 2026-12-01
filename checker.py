"""
Webセキュリティ設定チェッカー
指定したURLにアクセスし、レスポンスのヘッダーとCookieの設定を調べて、
問題点と対策を診断レポートの形で表示する。

使い方: python checker.py <URL>
※ 自分で用意したサーバーか、許可を得たサイトに対してだけ使うこと
"""
import sys
from datetime import datetime

import requests

# ---------------------------------------------------------------
# チェック項目の定義
# ---------------------------------------------------------------

SECURITY_HEADERS = {
    "Strict-Transport-Security": (
        "中",
        "HTTPで接続させられ、通信を盗聴されるおそれがあります",
        "Strict-Transport-Security ヘッダーを設定し、HTTPSでの接続を強制してください",
    ),
    "Content-Security-Policy": (
        "中",
        "XSSが起きたときに、不正なスクリプトの実行を防げません",
        "Content-Security-Policy ヘッダーを設定し、読み込めるスクリプトの場所を制限してください",
    ),
    "X-Content-Type-Options": (
        "低",
        "ブラウザがファイルの種類を推測し、画像などをスクリプトとして実行してしまうおそれがあります",
        "X-Content-Type-Options: nosniff を設定してください",
    ),
    "X-Frame-Options": (
        "中",
        "ページをほかのサイトの枠の中に埋め込まれ、クリックジャッキングに悪用されるおそれがあります",
        "X-Frame-Options: DENY または SAMEORIGIN を設定してください",
    ),
}

# 表示されていると情報漏えいにつながるヘッダー
LEAK_HEADERS = ["Server", "X-Powered-By"]

# Cookieに付いているべき属性  属性名: (危険度, 説明, 対策)
COOKIE_ATTRS = {
    "secure": (
        "中",
        "HTTPの通信でもCookieが送られ、盗聴されるおそれがあります",
        "Secure 属性を付けてください",
    ),
    "httponly": (
        "中",
        "XSSがあった場合に、JavaScriptからCookieを盗まれるおそれがあります",
        "HttpOnly 属性を付けてください",
    ),
    "samesite": (
        "低",
        "ほかのサイトからのリクエストにもCookieが付き、CSRFに悪用されるおそれがあります",
        "SameSite=Lax または Strict を付けてください",
    ),
}


def check_https(res, findings):
    """最終的にHTTPSで通信しているか"""
    if not res.url.startswith("https://"):
        findings.append((
            "中",
            "HTTPSが使われていません",
            "通信が暗号化されず、内容を盗聴・改ざんされるおそれがあります",
            "HTTPSを使い、HTTPでのアクセスはHTTPSへ転送してください",
        ))


def check_security_headers(res, findings):
    """必要なセキュリティヘッダーがあるか"""
    for name, (level, desc, fix) in SECURITY_HEADERS.items():
        if name not in res.headers:
            findings.append((level, f"{name} が設定されていません", desc, fix))


def check_leak_headers(res, findings):
    """ソフト名やバージョンが表示されていないか"""
    for name in LEAK_HEADERS:
        if name not in res.headers:
            continue
        value = res.headers[name]
        if any(c.isdigit() for c in value):
            findings.append((
                "低",
                f"{name} にバージョン情報が含まれています（{value}）",
                "使っているソフトとバージョンを知られ、既知の脆弱性を狙われるおそれがあります",
                f"{name} ヘッダーを削除するか、バージョンを表示しない設定にしてください",
            ))
        else:
            findings.append((
                "情報",
                f"{name} が表示されています（{value}）",
                "バージョンは含まれていませんが、使っているソフトの種類が分かります",
                f"必要がなければ {name} ヘッダーを削除してください",
            ))


def check_cookies(res, findings):
    """Cookieに必要な属性が付いているか"""
    cookies = res.raw.headers.getlist("Set-Cookie")
    for cookie in cookies:
        parts = cookie.split(";")
        cookie_name = parts[0].split("=")[0].strip()
        attrs = [p.strip().lower() for p in parts[1:]]

        for attr, (level, desc, fix) in COOKIE_ATTRS.items():
            if not any(a.startswith(attr) for a in attrs):
                findings.append((
                    level,
                    f"Cookie「{cookie_name}」に {attr} 属性がありません",
                    desc,
                    fix,
                ))


# ---------------------------------------------------------------
# レポートの表示
# ---------------------------------------------------------------

def print_report(url, res, findings):
    print("=" * 60)
    print(" Webセキュリティ設定 診断レポート")
    print("=" * 60)
    print(f" 対象URL   : {url}")
    if res.history:  # リダイレクトされた場合だけ表示
        print(f" 最終URL   : {res.url}（リダイレクト後）")
    print(f" 診断日時  : {datetime.now():%Y-%m-%d %H:%M:%S}")
    print(f" ステータス: {res.status_code}")
    print("-" * 60)

    # 危険度の高い順に並べる
    order = {"中": 0, "低": 1, "情報": 2}
    findings.sort(key=lambda f: order[f[0]])

    if not findings:
        print(" 問題は見つかりませんでした")
    for i, (level, title, desc, fix) in enumerate(findings, 1):
        print(f"[{i}] [危険度：{level}] {title}")
        print(f"    説明：{desc}")
        print(f"    対策：{fix}")
        print()

    print("-" * 60)
    counts = {lv: sum(1 for f in findings if f[0] == lv) for lv in order}
    print(f" まとめ：中 {counts['中']}件 ／ 低 {counts['低']}件 ／ 情報 {counts['情報']}件")
    print(f" Cookie数：{len(res.raw.headers.getlist('Set-Cookie'))}")
    print("=" * 60)


# ---------------------------------------------------------------
# メイン処理
# ---------------------------------------------------------------

def main():
    if len(sys.argv) != 2:
        print("使い方: python checker.py <URL>")
        sys.exit(1)

    url = sys.argv[1]
    try:
        res = requests.get(url, timeout=10)
    except requests.RequestException as e:
        print(f"接続できませんでした: {e}")
        sys.exit(1)

    findings = []
    check_https(res, findings)
    check_security_headers(res, findings)
    check_leak_headers(res, findings)
    check_cookies(res, findings)

    print_report(url, res, findings)


if __name__ == "__main__":
    main()

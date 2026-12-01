"""
checker.py の動作確認用のテストサーバー
  python test_server.py weak    → 対策なし（ポート8000）
  python test_server.py strong  → 対策あり（ポート8001）
自分のPCの中だけで動く（127.0.0.1）
"""
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

MODE = sys.argv[1] if len(sys.argv) > 1 else "weak"


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        if MODE == "weak":
            return "Apache/2.4.41 (Ubuntu)"  
        return "webserver"                     

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")

        if MODE == "weak":
            # 対策なし：セキュリティヘッダーを付けない
            self.send_header("X-Powered-By", "PHP/7.4.3")
            self.send_header("Set-Cookie", "session=abc123; Path=/")
        else:
            # 対策あり：必要なヘッダーと属性をすべて付ける
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Set-Cookie",
                             "session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax")

        self.end_headers()
        self.wfile.write(f"<h1>test server ({MODE})</h1>".encode())


if __name__ == "__main__":
    port = 8000 if MODE == "weak" else 8001
    print(f"{MODE} モードで起動しました: http://127.0.0.1:{port}")
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()

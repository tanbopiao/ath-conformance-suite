#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ATH 一致性测试套件（Conformance Suite）

对任意实现 ATH 1.0（schema 0.1）九步可信握手的网关做端到端一致性验证：
发现文档 → 九步握手 → 三方权限交集 → 令牌颁发与访问 → 吊销 → 预授权防伪。

令牌颁发主动携带客户端绑定证明（client_id + client_proof），防凭泄露的
request_id 截取令牌；不要求绑定的网关忽略多余字段，双向兼容。

兼容两种网关形态：
- 基础形态：步骤 7-8 用户确认无需确认证明；
- 增强形态：网关要求 confirmation_proof（HMAC-SHA256），此时需在配置中提供
  user_confirm_secret，或由网关运营方提供确认通道。

纯 Python 标准库，无第三方依赖。

用法：
    python3 runner.py https://api.example.com --config config.json
    ATH_CLIENT_ID=... ATH_CLIENT_SECRET=... ATH_CLIENT_DID=... python3 runner.py https://api.example.com

退出码：全部通过返回 0，任一失败返回 1。
"""
import argparse
import hashlib
import hmac
import json
import os
import secrets
import sys
import urllib.error
import urllib.request

DEFAULT_TIMEOUT = 10


class Suite:
    """收集并执行一致性检查项。"""

    def __init__(self, base_url: str, creds: dict, timeout: int = DEFAULT_TIMEOUT):
        self.base = base_url.rstrip("/")
        self.creds = creds
        self.timeout = timeout
        self.passed = []
        self.failed = []
        self.require_confirmation = False

    # ---- HTTP ----
    def post(self, path, obj, headers=None):
        req = urllib.request.Request(
            self.base + path, json.dumps(obj).encode(),
            {"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def get(self, path, headers=None):
        req = urllib.request.Request(self.base + path, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def check(self, name, cond, detail=""):
        (self.passed if cond else self.failed).append(name)
        mark = "  ✅ " if cond else "  ❌ "
        print(mark + name + (f"  [{detail}]" if detail else ""))

    # ---- 确认通道（兼容基础/增强两种网关形态）----
    def confirm(self, request_id, user_id, approved, scopes):
        """步骤 7-8 用户确认；网关要求确认证明时自动携带。"""
        body = {"request_id": request_id, "approved": approved, "scopes": scopes}
        s, pa = self.post("/ath/auth/confirm", body)
        if s == 403 and pa.get("error") == "confirm_proof_required":
            secret = self.creds.get("user_confirm_secret", "")
            if not secret:
                return s, pa
            proof = hmac.new(secret.encode(),
                             f"confirm:{request_id}:{user_id}".encode(),
                             hashlib.sha256).hexdigest()
            body["confirmation_proof"] = proof
            s, pa = self.post("/ath/auth/confirm", body)
        return s, pa

    # ---- 检查项 ----
    def run_all(self):
        self.check_discovery()
        hs = self.check_handshake_init()
        if hs is None:
            self.summary()
            return 1
        hs_id, nonce_b = hs
        if not self.check_identity_proof(hs_id, nonce_b):
            self.summary()
            return 1
        request_id = self.check_auth_request(hs_id)
        if request_id is None:
            self.summary()
            return 1
        token = self.check_scope_intersection_and_token(request_id)
        if token:
            self.check_protected_access(token)
            self.check_revocation(token)
        self.check_pre_authorization_forgery()
        self.summary()
        return 1 if self.failed else 0

    def check_discovery(self):
        print("== 步骤 0：发现文档 ==")
        s, disc = self.get("/.well-known/ath.json")
        # 版本断言动态化(2026-12-02): 接受 0.1/0.2——网关评审硬伤①修复后版本升 0.2,
        # 套件不再钉死字面值, 只要求版本字段存在且为已知协议版本
        ok = s == 200 and disc.get("ath_version") in ("0.1", "0.2")
        self.check("发现文档 200 且版本已知(0.1/0.2)", ok,
                   "" if ok else f"status={s} version={disc.get('ath_version')}")

    def check_handshake_init(self):
        print("== 步骤 1-2：握手发起 ==")
        nonce_a = secrets.token_hex(16)
        s, hr = self.post("/ath/handshake/init",
                          {"client_did": self.creds["client_did"], "nonce": nonce_a})
        ok = s == 200 and hr.get("type") == "handshake_response"
        self.check("握手响应 200", ok)
        ok2 = (hr.get("server_did", "").startswith("did:ath:")
               and len(hr.get("nonce", "")) >= 16)
        self.check("握手响应含服务端 DID 与 nonce B", ok2)
        if ok and ok2:
            return hr["hs_id"], hr["nonce"]
        return None

    def check_identity_proof(self, hs_id, nonce_b):
        print("== 步骤 3-4：身份证明 ==")
        proof = hmac.new(self.creds["client_secret"].encode(),
                         nonce_b.encode(), hashlib.sha256).hexdigest()
        s, ir = self.post("/ath/handshake/verify",
                          {"hs_id": hs_id, "client_id": self.creds["client_id"],
                           "proof": proof})
        ok = s == 200 and ir.get("success") is True
        self.check("身份验证通过", ok)
        scopes = ir.get("metadata", {}).get("scopes_supported", [])
        self.check("返回支持权限列表", "a2a:discover" in scopes)
        self.require_confirmation = bool(
            ir.get("metadata", {}).get("require_user_confirmation"))
        return ok

    def check_auth_request(self, hs_id):
        print("== 步骤 5-6：权限请求（含越权项）==")
        s, ar = self.post("/ath/auth/request",
                          {"hs_id": hs_id, "client_id": self.creds["client_id"],
                           "user_id": self.creds.get("user_id", "user-test"),
                           "scopes": ["a2a:discover", "a2a:tasks:read", "secret:root"]})
        ok = s == 200 and ar.get("type") == "authorization_confirmation_request"
        self.check("授权确认请求 200", ok)
        return ar.get("request_id") if ok else None

    def check_scope_intersection_and_token(self, request_id):
        print("== 步骤 7-8：用户确认（只同意合法项）==")
        user_id = self.creds.get("user_id", "user-test")
        s, pa = self.confirm(request_id, user_id, True,
                             ["a2a:discover", "a2a:tasks:read"])
        if s == 403 and pa.get("error") == "confirm_proof_required":
            self.check("三方权限交集生效", False,
                       "网关要求确认证明，请在配置中提供 user_confirm_secret")
            self.check("越权项被拦截", False, "同上")
            print("== 步骤 9：颁发令牌 ==")
            self.check("令牌颁发 200", False, "同上")
            return None
        final = pa.get("scope_intersection", {}).get("final", [])
        self.check("三方权限交集生效",
                   s == 200 and final == ["a2a:discover", "a2a:tasks:read"])
        self.check("越权项被拦截", "secret:root" not in final)

        print("== 步骤 9：颁发令牌 ==")
        # 令牌颁发主动携带客户端绑定证明 (client_id + client_proof):
        # 防止凭泄露的 request_id 截取令牌; 不要求绑定的网关会忽略多余字段, 双向兼容
        proof = hmac.new(self.creds["client_secret"].encode(),
                         f"token:{request_id}".encode(), hashlib.sha256).hexdigest()
        s, tr = self.post("/ath/token", {"request_id": request_id,
                                         "client_id": self.creds["client_id"],
                                         "client_proof": proof})
        token = tr.get("access_token", "")
        self.check("令牌颁发 200", s == 200 and token.startswith("ath_"))
        return token if token.startswith("ath_") else None

    def check_protected_access(self, token):
        print("== 受保护端点 ==")
        s, pr = self.get("/ath/protected/ping", {"Authorization": "Bearer " + token})
        self.check("令牌访问 200",
                   s == 200 and pr.get("agent_did") == self.creds["client_did"])
        s2, pr2 = self.get("/ath/protected/ping")
        self.check("无令牌 401", pr2.get("error") == "unauthorized")

    def check_revocation(self, token):
        print("== 吊销 ==")
        s, _ = self.post("/ath/token/revoke", {},
                         {"Authorization": "Bearer " + token})
        s2, pr3 = self.get("/ath/protected/ping", {"Authorization": "Bearer " + token})
        self.check("吊销后访问 401",
                   s == 200 and s2 == 401 and pr3.get("detail") == "revoked")

    def check_pre_authorization_forgery(self):
        print("== 预授权通道防伪 ==")
        s, hr2 = self.post("/ath/handshake/init",
                           {"client_did": self.creds["client_did"],
                            "nonce": secrets.token_hex(16)})
        proof2 = hmac.new(self.creds["client_secret"].encode(),
                          hr2.get("nonce", "").encode(), hashlib.sha256).hexdigest()
        self.post("/ath/handshake/verify",
                  {"hs_id": hr2.get("hs_id"), "client_id": self.creds["client_id"],
                   "proof": proof2})
        # 伪造预授权凭证必须被显式拒绝（4xx），且不得被视为用户已同意
        s, ar2 = self.post("/ath/auth/request",
                           {"hs_id": hr2.get("hs_id"),
                            "client_id": self.creds["client_id"],
                            "user_id": self.creds.get("user_id", "user-test"),
                            "scopes": ["truth:report"],
                            "pre_authorization": "invalid"})
        rejected = 400 <= s < 500
        not_consented = "user_consented" not in json.dumps(ar2)
        self.check("伪造预授权不被采信", rejected and not_consented,
                   "" if (rejected and not_consented) else f"status={s}")

    def summary(self):
        print()
        total = len(self.passed) + len(self.failed)
        line = f"通过 {len(self.passed)}/{total} 项"
        if self.failed:
            line += "，失败: " + ", ".join(self.failed)
        print(line)


def load_creds(args):
    creds = {}
    if args.config:
        with open(args.config, encoding="utf-8") as f:
            creds = json.load(f)
    env_map = {
        "ATH_CLIENT_ID": "client_id",
        "ATH_CLIENT_SECRET": "client_secret",
        "ATH_CLIENT_DID": "client_did",
        "ATH_USER_ID": "user_id",
        "ATH_USER_CONFIRM_SECRET": "user_confirm_secret",
    }
    for env_key, cred_key in env_map.items():
        if env_key in os.environ:
            creds[cred_key] = os.environ[env_key]
    missing = [k for k in ("client_id", "client_secret", "client_did") if not creds.get(k)]
    if missing:
        print("缺少凭证字段: " + ", ".join(missing))
        print("请通过 --config config.json 或环境变量 ATH_CLIENT_ID / ATH_CLIENT_SECRET / ATH_CLIENT_DID 提供。")
        sys.exit(2)
    return creds


def main():
    ap = argparse.ArgumentParser(description="ATH 1.0 一致性测试套件")
    ap.add_argument("base_url", help="被测网关基址，如 https://api.example.com")
    ap.add_argument("--config", help="凭证配置文件路径（JSON）")
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    args = ap.parse_args()
    creds = load_creds(args)
    suite = Suite(args.base_url, creds, timeout=args.timeout)
    sys.exit(suite.run_all())


if __name__ == "__main__":
    main()

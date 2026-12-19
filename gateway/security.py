"""Fixed local accounts, password verification, short-lived JWTs and role policies."""
import hashlib
import hmac
import secrets
import time
import jwt

ROLES = {"user": {"chat"}, "auditor": {"audit"}, "admin": {"chat", "audit", "policy"}}
class Auth:
    def __init__(self, settings):
        self.s = settings
        self.accounts = {}
        for name, pwd in (("user",settings.user_password),("auditor",settings.auditor_password),("admin",settings.admin_password)):
            salt = secrets.token_bytes(16)
            self.accounts[name] = (salt, self._hash(pwd, salt))
        self.dummy = (secrets.token_bytes(16), secrets.token_bytes(32))

    @staticmethod
    def _hash(password, salt):
        return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000)

    def login(self, username, password):
        salt, expected = self.accounts.get(username, self.dummy)
        good = hmac.compare_digest(self._hash(password, salt), expected)
        if not (username in self.accounts and good):
            return None
        now = int(time.time())
        return jwt.encode({"sub":username,"role":username,"iss":self.s.issuer,"aud":self.s.audience,
                           "iat":now,"nbf":now,"exp":now+self.s.ttl,"jti":secrets.token_hex(16)},
                          self.s.jwt_secret,algorithm="HS256")

    def decode(self, token):
        claims = jwt.decode(token, self.s.jwt_secret, algorithms=["HS256"], issuer=self.s.issuer,
                            audience=self.s.audience, options={"require":["sub","role","iss","aud","iat","nbf","exp","jti"]})
        if claims["sub"] not in self.accounts or claims["role"] != claims["sub"]:
            raise jwt.InvalidTokenError("Account/role mismatch")
        return claims

    @staticmethod
    def permitted(claims, action):
        return action in ROLES.get(claims["role"], set())

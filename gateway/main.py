"""FastAPI application factory."""
from contextlib import asynccontextmanager
import logging
from pathlib import Path
import threading
import time
import uuid
from fastapi import FastAPI, Depends, HTTPException, Request, Query
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, FileResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ConfigDict
import jwt
from .config import Settings, ROOT
from .security import Auth
from .limits import MemoryBucket, RedisBucket
from .audit import AuditStore
from .guardrails import Masker
from .llm import Knowledge,MockModel,CompatibleModel
from .pipeline import Pipeline

log=logging.getLogger("gateway")
bearer=HTTPBearer(auto_error=False)
AUDITED={"/v1/auth/token":"login","/v1/chat":"chat","/v1/audit":"audit","/v1/policy":"policy"}

class LoginBody(BaseModel):
    model_config=ConfigDict(extra="forbid")
    username:str=Field(min_length=1,max_length=64)
    password:str=Field(min_length=1,max_length=256)

class ChatBody(BaseModel):
    model_config=ConfigDict(extra="forbid")
    prompt:str=Field(min_length=1,max_length=4000)
    use_rag:bool=True

class BodyLimitMiddleware:
    """Bound bodies including chunked transfer, before the JSON parser."""
    def __init__(self,app,max_bytes):
        self.app=app
        self.max_bytes=max_bytes
    async def __call__(self,scope,receive,send):
        if scope["type"]!="http" or scope["method"] not in ("POST","PUT","PATCH"):
            return await self.app(scope,receive,send)
        data=bytearray()
        while True:
            event=await receive()
            if event["type"]=="http.disconnect":
                return
            if event["type"]!="http.request":
                continue
            data.extend(event.get("body",b""))
            if len(data)>self.max_bytes:
                return await JSONResponse({"detail":"Request body too large"},status_code=413)(scope,receive,send)
            if not event.get("more_body",False):
                break
        delivered=False
        async def replay():
            nonlocal delivered
            if not delivered:
                delivered=True
                return {"type":"http.request","body":bytes(data),"more_body":False}
            return await receive()
        await self.app(scope,replay,send)

def create_app(settings=None, *, model=None, masker=None, bucket=None, knowledge=None):
    s=(settings or Settings()).validate()

    @asynccontextmanager
    async def lifespan(app):
        app.state.auth=Auth(s)
        app.state.bucket=bucket or (RedisBucket(s.redis_url) if s.mode=="service" else MemoryBucket())
        app.state.audit=AuditStore(s.database_url,postgres=s.mode=="service")
        try:
            if not app.state.bucket.ping():
                raise RuntimeError("Rate limiter unavailable")
            app.state.pipeline=Pipeline(masker or Masker(s.pii_backend),knowledge or Knowledge(),
                                       model or (MockModel() if s.llm_backend=="mock" else CompatibleModel(s)))
            app.state.slots=threading.BoundedSemaphore(4)
            yield
        finally:
            app.state.audit.close()

    app=FastAPI(title="LLM Security Gateway 2026",version="1.0.0",lifespan=lifespan,
                description="Defensive gateway for a fictional support knowledge base. Synthetic demo model by default.")
    @app.exception_handler(RequestValidationError)
    async def invalid(request, exc):
        request.state.reason="validation"
        return JSONResponse({"detail":"Invalid request fields"},status_code=422)

    @app.middleware("http")
    async def security_and_audit(request,call_next):
        start=time.monotonic()
        request.state.request_id=str(uuid.uuid4())
        request.state.principal="anonymous"
        request.state.reason="ok"
        request.state.decision="allowed"
        request.state.pii_count=0
        request.state.input_chars=0
        try:
            response=await call_next(request)
        except Exception:
            # Fixed message only: backend exceptions may contain user payload.
            log.error("Gateway operation failed; request_id=%s",request.state.request_id)
            request.state.reason="internal_unavailable"
            response=JSONResponse({"detail":"Service temporarily unavailable"},status_code=503)
        if request.url.path in AUDITED:
            if response.status_code>=400:
                request.state.decision="denied" if response.status_code<500 else "error"
                if request.state.reason=="ok":
                    request.state.reason="http_"+str(response.status_code)
            try:
                from starlette.concurrency import run_in_threadpool
                await run_in_threadpool(app.state.audit.write,request.state.request_id,request.state.principal,
                    AUDITED[request.url.path],request.state.decision,request.state.reason,response.status_code,
                    int((time.monotonic()-start)*1000),request.state.pii_count,request.state.input_chars)
            except Exception:
                log.error("Audit write unavailable; request_id=%s",request.state.request_id)
                response=JSONResponse({"detail":"Audit service unavailable"},status_code=503)
        response.headers["X-Request-ID"]=request.state.request_id
        response.headers["X-Content-Type-Options"]="nosniff"
        response.headers["X-Frame-Options"]="DENY"
        response.headers["Referrer-Policy"]="no-referrer"
        response.headers["Cache-Control"]="no-store"
        if request.url.path=="/" or request.url.path.startswith("/static/"):
            response.headers["Content-Security-Policy"]="default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        return response
    # Added last so body limit is outermost; oversize denials precede normal audit middleware.
    app.add_middleware(BodyLimitMiddleware,max_bytes=s.max_body)

    def quota(request,key,capacity,refill):
        try:
            ok,left,retry=app.state.bucket.take(key,capacity,refill)
        except Exception:
            request.state.reason="rate_store_unavailable"
            raise HTTPException(503,"Rate limiter unavailable")
        if not ok:
            request.state.reason="rate_limited"
            raise HTTPException(429,"Rate limit exceeded",headers={"Retry-After":str(max(1,retry))})
        return left

    def require(action):
        def dependency(request:Request, credentials:HTTPAuthorizationCredentials|None=Depends(bearer)):
            if not credentials:
                request.state.reason="missing_token"
                raise HTTPException(401,"Authentication required",headers={"WWW-Authenticate":"Bearer"})
            try:
                claims=app.state.auth.decode(credentials.credentials)
            except (jwt.InvalidTokenError,ValueError,TypeError):
                request.state.reason="invalid_token"
                raise HTTPException(401,"Invalid or expired token",headers={"WWW-Authenticate":"Bearer"})
            request.state.principal=claims["sub"]
            if not app.state.auth.permitted(claims,action):
                request.state.reason="rbac_denied"
                raise HTTPException(403,"Permission denied")
            return claims
        return dependency

    @app.get("/",include_in_schema=False)
    def index():
        return FileResponse(ROOT/"web/index.html")
    app.mount("/static",StaticFiles(directory=ROOT/"web"),name="static")

    @app.get("/health/live")
    def live():
        return {"status":"ok"}

    @app.get("/health/ready")
    def ready():
        try:
            if not (app.state.bucket.ping() and app.state.audit.ping()):
                raise RuntimeError()
        except Exception:
            raise HTTPException(503,"Dependency unavailable")
        return {"status":"ready","mode":s.mode,"model_backend":s.llm_backend,"pii_backend":s.pii_backend}

    @app.post("/v1/auth/token")
    def login(body:LoginBody,request:Request):
        peer=request.client.host if request.client else "unknown"
        quota(request,"login:"+peer,8,0.2)
        token=app.state.auth.login(body.username,body.password)
        if not token:
            request.state.reason="bad_credentials"
            raise HTTPException(401,"Invalid credentials")
        request.state.principal=body.username
        return {"access_token":token,"token_type":"bearer","expires_in":s.ttl,"role":body.username}

    @app.post("/v1/chat")
    def chat(body:ChatBody,request:Request,claims=Depends(require("chat"))):
        if not body.prompt.strip() or len(body.prompt)>s.max_input:
            request.state.reason="validation"
            raise HTTPException(422,"Invalid prompt")
        request.state.input_chars=len(body.prompt)
        left=quota(request,"chat:"+claims["sub"],s.capacity,s.refill)
        if not app.state.slots.acquire(blocking=False):
            request.state.reason="concurrency_limit"
            raise HTTPException(429,"Gateway busy",headers={"Retry-After":"1"})
        try:
            result=app.state.pipeline.run(body.prompt,claims["role"],body.use_rag)
        finally:
            app.state.slots.release()
        request.state.decision=result.decision
        request.state.reason=result.reason
        request.state.pii_count=result.pii_count
        return {"request_id":request.state.request_id,"answer":result.answer,"decision":result.decision,
                "reason":result.reason,"pii_count":result.pii_count,"sources":result.sources,"remaining_tokens":left}

    @app.get("/v1/audit")
    def audit(request:Request,limit:int=Query(50,ge=1,le=200),claims=Depends(require("audit"))):
        quota(request,"audit:"+claims["sub"],20,1)
        return {"events":app.state.audit.recent(limit)}

    @app.get("/v1/policy")
    def policy(request:Request,claims=Depends(require("policy"))):
        quota(request,"policy:"+claims["sub"],20,1)
        return {"mode":s.mode,"model_backend":s.llm_backend,"pii_backend":s.pii_backend,
                "capacity":s.capacity,"refill_per_second":s.refill,"max_input_chars":s.max_input,
                "roles":{"user":["chat"],"auditor":["audit"],"admin":["chat","audit","policy"]}}
    return app

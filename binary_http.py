"""M6 binary chunk transport: device-bound HTTPS routes.

Every request requires the paired device's original outbound HTTPS credential.
This module registers no owner grant, OAuth scope, shell or file-system tools.
All jobs are separately owner-approved and bounded in binary_transfer.py.
"""
from __future__ import annotations

import base64
import binascii
import json
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse

from binary_transfer import BinaryChunkRelay
from device_registry import DeviceRegistry


class InvalidBinaryRequest(ValueError):
    pass


def _response(body: dict, status: int = 200) -> JSONResponse:
    return JSONResponse(body, status_code=status, headers={
        "Cache-Control":"no-store", "X-Content-Type-Options":"nosniff"
    })


async def _json_body(request: Request, allowed: set[str], limit: int) -> dict:
    if request.headers.get("content-type","").split(";",1)[0].strip().lower() != "application/json":
        raise InvalidBinaryRequest("JSON required")
    # Reject known oversize requests before reading the body.
    length = request.headers.get("content-length")
    if length is not None:
        try:
            if int(length) < 0 or int(length) > limit:
                raise InvalidBinaryRequest("Invalid body length")
        except ValueError as exc:
            raise InvalidBinaryRequest("Invalid body length") from exc
    body = bytearray()
    async for piece in request.stream():
        if len(body) + len(piece) > limit:
            raise InvalidBinaryRequest("Request too large")
        body.extend(piece)
    try:
        data = json.loads(body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise InvalidBinaryRequest("Invalid JSON") from exc
    if not isinstance(data, dict) or set(data) - allowed:
        raise InvalidBinaryRequest("Invalid field list")
    return data


def register_binary_agent_routes(mcp: Any, registry: DeviceRegistry,
                                 jobs: BinaryChunkRelay):
    """Attach four outbound binary transfer routes to an existing FastMCP app."""
    if registry is None or jobs is None:
        return

    def authenticate(request: Request, data: dict) -> str | None:
        device = data.get("device_id")
        if not isinstance(device,str):
            return None
        bearer=request.headers.get("authorization","")
        if not bearer.startswith("Bearer "):
            return None
        return device if registry.authenticate(device,bearer[7:]) else None

    @mcp.custom_route("/agent/binary/source", methods=["POST"])
    async def source(request: Request) -> JSONResponse:
        try:
            data=await _json_body(request, {"device_id"}, 320)
            if set(data)!={"device_id"}:
                raise InvalidBinaryRequest("Invalid source request")
            device=authenticate(request,data)
            if device is None:
                return _response({"error":"Denied"},401)
            job=jobs.source_claim(device)
        except (InvalidBinaryRequest, TypeError, KeyError):
            return _response({"error":"Invalid request"},400)
        return _response({"job":job})

    @mcp.custom_route("/agent/binary/submit", methods=["POST"])
    async def submit(request: Request) -> JSONResponse:
        try:
            data=await _json_body(request,{
                "device_id","id","lease","offset","data_base64"
            },95000)
            if set(data)!={"device_id","id","lease","offset","data_base64"}:
                raise InvalidBinaryRequest("Invalid submit request")
            device=authenticate(request,data)
            if device is None:
                return _response({"error":"Denied"},401)
            encoded=data["data_base64"]
            if not isinstance(encoded,str) or len(encoded)>90000:
                raise InvalidBinaryRequest("Invalid encoding")
            try:
                raw=base64.b64decode(encoded,validate=True)
            except (ValueError,binascii.Error) as exc:
                raise InvalidBinaryRequest("Invalid base64") from exc
            if len(raw)==0 or len(raw)>65536:
                raise InvalidBinaryRequest("Invalid chunk size")
            ok=jobs.source_submit(device,data["id"],data["lease"],data["offset"],raw)
        except (InvalidBinaryRequest, TypeError, KeyError):
            return _response({"error":"Invalid chunk"},400)
        return _response({"ok":bool(ok)},200 if ok else 409)

    @mcp.custom_route("/agent/binary/destination", methods=["POST"])
    async def destination(request: Request) -> JSONResponse:
        try:
            data=await _json_body(request,{"device_id"},320)
            if set(data)!={"device_id"}:
                raise InvalidBinaryRequest("Invalid destination request")
            device=authenticate(request,data)
            if device is None:
                return _response({"error":"Denied"},401)
            job=jobs.destination_claim(device)
            if job is not None:
                job={**job, "data_base64":base64.b64encode(job["data"]).decode("ascii")}
                del job["data"]
        except (InvalidBinaryRequest, TypeError, KeyError):
            return _response({"error":"Invalid request"},400)
        return _response({"job":job})

    @mcp.custom_route("/agent/binary/ack", methods=["POST"])
    async def acknowledge(request: Request) -> JSONResponse:
        try:
            data=await _json_body(request,{
                "device_id","id","lease","offset","chunk_sha256","final_sha256"
            },700)
            mandatory={"device_id","id","lease","offset","chunk_sha256"}
            if not mandatory.issubset(data):
                raise InvalidBinaryRequest("Invalid acknowledgement")
            device=authenticate(request,data)
            if device is None:
                return _response({"error":"Denied"},401)
            ok=jobs.destination_ack(
                device,data["id"],data["lease"],data["offset"],data["chunk_sha256"],
                final_sha256=data.get("final_sha256"))
        except (InvalidBinaryRequest, TypeError, KeyError):
            return _response({"error":"Invalid acknowledgement"},400)
        return _response({"ok":bool(ok)},200 if ok else 409)

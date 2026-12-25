"""Intentionally vulnerable LOCAL test fixture for VigilAPI scanner verification.

Do NOT expose this app to any non-loopback network interface.
Run locally only with: uvicorn lab_target:app --host 127.0.0.1 --port 9000
"""

from fastapi import FastAPI, Response

app = FastAPI()


@app.api_route("/{full_path:path}", methods=["GET"])
def anything(full_path: str, response: Response):
    response.headers["Access-Control-Allow-Origin"] = "*"  # intentional weak CORS
    if "debug" in full_path:
        return Response(
            "Traceback (most recent call last): internal exception in debug handler",
            status_code=500,
        )  # intentional internal detail leak
    return {"path": "/" + full_path, "note": "no auth, no rate limit"}

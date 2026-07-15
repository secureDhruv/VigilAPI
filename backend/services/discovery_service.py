import requests

def fetch_openapi_spec(spec_url: str):
    response = requests.get(spec_url, timeout=10)
    response.raise_for_status()
    return response.json()

def extract_endpoints(spec: dict):
    endpoints = []
    paths = spec.get("paths", {})
    for path, methods in paths.items():
        for method in methods.keys():
            if method.upper() in ("GET", "POST", "PUT", "DELETE", "PATCH"):
                endpoints.append({"path": path, "method": method.upper()})
    return endpoints
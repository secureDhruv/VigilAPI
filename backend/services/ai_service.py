import os
from google import genai

def explain_findings(path: str, method: str, findings: list) -> str:
    lines = "\n".join(f"- [{f['owasp']}] {f['issue']}: {f['detail']}" for f in findings[:10])
    prompt = (
        "You are a security mentor. Explain these API findings for a junior developer.\n"
        f"Endpoint: {method} {path}\nFindings:\n{lines}\n\n"
        "For each finding give: why it matters (1 sentence) and how to fix it (1 to 2 sentences). "
        "Keep it under 150 words. Do not invent findings that are not listed."
    )
    try:
        client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])
        resp = client.models.generate_content(
            model=os.environ.get("GEMINI_MODEL", "gemini-3.8-flash"),
            contents=prompt,
        )
        return resp.text
    except Exception as e:
        return f"AI explanation unavailable ({type(e).__name__}). Check GEMINI_API_KEY and GEMINI_MODEL in .env."
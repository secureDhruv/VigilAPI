from fastapi import FastAPI
from dotenv import load_dotenv
from config import settings

load_dotenv()

from database import Base, engine
from routers import auth, discovery, scanner, ai
from models import user, api_endpoint, scan

Base.metadata.create_all(bind=engine)

app = FastAPI()
from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_origins),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(auth.router)
app.include_router(discovery.router)
app.include_router(scanner.router)
app.include_router(ai.router)

@app.get("/")
def read_root():
    return {"status": "VigilAPI backend running"}
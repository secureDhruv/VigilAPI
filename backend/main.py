from fastapi import FastAPI
from dotenv import load_dotenv
load_dotenv()

from database import Base, engine
from routers import auth, discovery, scanner, ai
from models import user, api_endpoint

Base.metadata.create_all(bind=engine)

app = FastAPI()
app.include_router(auth.router)
app.include_router(discovery.router)
app.include_router(scanner.router)
app.include_router(ai.router)

@app.get("/")
def read_root():
    return {"status": "VigilAPI backend running"}
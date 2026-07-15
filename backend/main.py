from fastapi import FastAPI
from dotenv import load_dotenv
load_dotenv()

from database import Base, engine
from routers import auth, discovery
from models import user, api_endpoint

Base.metadata.create_all(bind=engine)

app = FastAPI()
app.include_router(auth.router)
app.include_router(discovery.router)

@app.get("/")
def read_root():
    return {"status": "VigilAPI backend running"}
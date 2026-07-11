from fastapi import FastAPI
from dotenv import load_dotenv
load_dotenv()

from database import Base, engine
from routers import auth

Base.metadata.create_all(bind=engine)

app = FastAPI()
app.include_router(auth.router)

@app.get("/")
def read_root():
    return {"status": "VigilAPI backend running"}
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from .database import initialize_database
from .nvd_fetcher import fetch_and_store
from .routes import cve_routes

app = FastAPI(title="NVD CVE API")

# Enable CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/static", StaticFiles(directory="app/static"), name="static")


initialize_database()
# fetch_and_store()

app.include_router(cve_routes.router)
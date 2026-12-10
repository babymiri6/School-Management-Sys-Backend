from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="School Management System Backend")

# Allows frontend clients (web or mobile dev origins) to call this API without browser CORS blocks
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Quick endpoint to verify the server is running and reachable
@app.get("/health")
def health_check():
    return {"status": "ok"}
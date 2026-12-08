from fastapi import FastAPI

app = FastAPI(
    title="CyberPulse API",
    description="Cybersecurity Intelligence Platform",
    version="1.0.0",
)


@app.get("/")
def root():
    return {"message": "Welcome to CyberPulse API"}


@app.get("/health")
def health_check():
    return {"status": "healthy"}
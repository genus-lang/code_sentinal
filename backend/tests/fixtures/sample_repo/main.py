from fastapi import FastAPI
from services.payment import process_payment

app = FastAPI()


@app.post("/checkout")
async def checkout(amount: float):
    return process_payment(amount)


@app.get("/health")
def health():
    return {"ok": True}

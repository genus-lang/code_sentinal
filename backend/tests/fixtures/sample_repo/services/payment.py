from services.models import Order


def process_payment(amount: float) -> dict:
    return {"charged": amount, "model": Order.__name__}

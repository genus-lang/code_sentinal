"""Clean, well-tested control module used to measure False Positives and Mutation Score."""


def calculate_subtotal(prices: list[float]) -> float:
    return round(sum(prices), 2)


def apply_discount(amount: float, percent: float) -> float:
    if amount < 0:
        raise ValueError("Amount cannot be negative")
    if percent < 0 or percent > 100:
        raise ValueError("Percent must be between 0 and 100")
    return round(amount * (1.0 - percent / 100.0), 2)


def is_free_shipping(order_total: float, threshold: float = 50.0) -> bool:
    return order_total >= threshold

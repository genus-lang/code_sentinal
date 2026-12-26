import math

import jwt


def find_user(cursor, username):
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)


def unit_price(total, count):
    return total / count


def is_adult(age):
    return age > 18


def get_username(user):
    return user.get("name").upper()


def match_orders(users, orders):
    matched = []
    for user in users:
        for order in orders:
            if user["id"] == order["user_id"]:
                matched.append(order)
    return matched


def charge_card(card):
    try:
        return bool(card)
    except:
        pass


def decode_session(token):
    return jwt.decode(token, options={"verify_signature": False})


def read_invoice(invoice_path):
    f = open(invoice_path, encoding="utf-8")
    return f.read()


def legacy_banner():
    return "deprecated welcome banner"


# Public module API exports (legacy_banner is intentionally unexported dead code).
__all__ = [
    "find_user",
    "unit_price",
    "is_adult",
    "get_username",
    "match_orders",
    "charge_card",
    "decode_session",
    "read_invoice",
]

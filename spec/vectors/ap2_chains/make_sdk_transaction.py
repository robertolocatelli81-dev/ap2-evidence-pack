#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""One complete AP2 transaction with Google's AP2 SDK: open and closed checkout mandate, open and closed payment mandate,
the merchant's signed checkout, the two receipts, and what the SDK itself says of them. Keys are generated here and only
their public halves are written, so every run writes another transaction: sdk_transaction.json is the one of 2026-12-25.
Needs cryptography, jwcrypto, sd-jwt and pydantic, in a venv of its own. Run:
    AP2_SDK_PATH=/path/to/AP2/code/sdk/python python3 make_sdk_transaction.py OUT.json"""
import base64
import datetime
import hashlib
import json
import os
import sys

sys.path.insert(0, os.environ["AP2_SDK_PATH"])
from jwcrypto.jwk import JWK  # noqa: E402
from ap2.sdk.mandate import MandateClient  # noqa: E402
from ap2.sdk.receipt_wrapper import ReceiptClient  # noqa: E402
from ap2.sdk.jwt_helper import create_jwt  # noqa: E402
from ap2.sdk.checkout_mandate_chain import CheckoutMandateChain  # noqa: E402
from ap2.sdk.payment_mandate_chain import PaymentMandateChain  # noqa: E402
from ap2.sdk.constraints import MandateContext  # noqa: E402
from ap2.sdk.generated.open_checkout_mandate import OpenCheckoutMandate, AllowedMerchants, LineItems, LineItemRequirements, Item  # noqa: E402
from ap2.sdk.generated.checkout_mandate import CheckoutMandate  # noqa: E402
from ap2.sdk.generated import open_payment_mandate as opm  # noqa: E402
from ap2.sdk.generated.payment_mandate import PaymentMandate  # noqa: E402
from ap2.sdk.generated.types.merchant import Merchant  # noqa: E402
from ap2.sdk.generated.types.amount import Amount  # noqa: E402
from ap2.sdk.generated.types.payment_instrument import PaymentInstrument  # noqa: E402
from ap2.sdk.generated.types.pisp import PISP  # noqa: E402


def h(s):
    return base64.urlsafe_b64encode(hashlib.sha256(s.encode("ascii")).digest()).decode().rstrip("=")


out = sys.argv[1]
now = int(datetime.datetime.now(datetime.timezone.utc).timestamp())
key = {n: JWK.generate(kty="EC", crv="P-256") for n in ("user", "agent", "merchant", "psp")}
pub = {n: {k: v for k, v in json.loads(k_.export_public()).items() if k in ("kty", "crv", "x", "y")} for n, k_ in key.items()}
mc, rc = MandateClient(), ReceiptClient()
shop = Merchant(id="merchant-1", name="Example Shop", website="https://shop.example")
card = PaymentInstrument(id="instrument-1", type="card")
psp = PISP(legal_name="Example PSP Ltd", brand_name="ExamplePSP", domain_name="psp.example")
cnf = {"jwk": pub["agent"]}

open_checkout = mc.create([OpenCheckoutMandate(constraints=[AllowedMerchants(allowed=[shop]), LineItems(items=[LineItemRequirements(
    id="need-1", acceptable_items=[Item(id="sku-1", title="Example item")], quantity=2)])], cnf=cnf, iat=now)], key["user"])
checkout = {"id": "checkout-1", "merchant": shop.model_dump(), "line_items": [{"id": "line-1", "item": {"id": "sku-1", "title": "Example item", "price": 2500},
            "quantity": 2, "totals": [{"type": "subtotal", "amount": 5000}, {"type": "total", "amount": 5000}]}], "status": "ready_for_complete", "currency": "EUR",
            "totals": [{"type": "subtotal", "amount": 5000}, {"type": "total", "amount": 5000}], "links": []}
checkout_jwt = create_jwt({"alg": "ES256", "typ": "JWT"}, checkout, key["merchant"])
closed_checkout = mc.present(key["agent"], open_checkout, [CheckoutMandate(checkout_jwt=checkout_jwt, checkout_hash=h(checkout_jwt), iat=now)], aud="merchant", nonce="nonce-checkout")

ref = h(open_checkout.split("~", 1)[0])   # the open checkout mandate: the hash of its issuer JWT
# frequency as a string: the SDK at b4587ac cannot serialize its own Frequency enum (TypeError in sd_jwt)
open_payment = mc.create([opm.OpenPaymentMandate(constraints=[
    opm.AmountRange(currency="EUR", max=6000, min=100), opm.AllowedPayees(allowed=[shop]), opm.AllowedPaymentInstruments(allowed=[card]),
    opm.AllowedPisps(allowed=[psp]), opm.PaymentReference(conditional_transaction_id=ref),
    opm.AgentRecurrence.model_construct(type="payment.agent_recurrence", frequency="ON_DEMAND", max_occurrences=3), opm.Budget(max=100, currency="EUR")], cnf=cnf, iat=now)], key["user"])
content = PaymentMandate(transaction_id=h(checkout_jwt), payee=shop, pisp=psp, payment_amount=Amount(amount=5000, currency="EUR"), payment_instrument=card, iat=now)
closed_payment = mc.present(key["agent"], open_payment, [content], aud="credentials-provider", nonce="nonce-payment")

pr = rc.create_payment_receipt(content, h(mc.get_closed_mandate_jwt(closed_payment)))
cr = rc.create_checkout_receipt("https://shop.example", h(mc.get_closed_mandate_jwt(closed_checkout)), "order-1")
receipts = {"payment": create_jwt({"alg": "ES256", "typ": "JWT"}, pr.model_dump(mode="json"), key["psp"]),
            "checkout": create_jwt({"alg": "ES256", "typ": "JWT"}, cr.model_dump(mode="json"), key["merchant"])}


user = JWK(**pub["user"])
c = CheckoutMandateChain.parse(mc.verify(closed_checkout, lambda t: user, expected_aud="merchant", expected_nonce="nonce-checkout"))
p = PaymentMandateChain.parse(mc.verify(closed_payment, lambda t: user, expected_aud="credentials-provider", expected_nonce="nonce-payment"))


def judge(uses, total):
    return p.verify(expected_transaction_id=h(checkout_jwt), expected_open_checkout_hash=ref, mandate_context=MandateContext(total_amount=total, total_uses=uses))


sdk = {"checkout": c.verify(expected_checkout_hash=h(checkout_jwt), checkout_jwt=checkout_jwt),
       "payment": judge(0, 0), "payment, 2 uses and 50.00 before": judge(2, 5000), "payment, 2 uses and 50.02 before": judge(2, 5002), "payment, 3 uses before": judge(3, 0),
       "receipts": [rc.verify_receipt(receipts[k], JWK(**pub[w]), lambda r, x=x: r == h(mc.get_closed_mandate_jwt(x)), k == "payment")
                    for k, w, x in (("payment", "psp", closed_payment), ("checkout", "merchant", closed_checkout))]}
print(json.dumps(sdk, indent=1))
doc = {"checkout_chain": closed_checkout, "payment_chain": closed_payment, "checkout_receipt": receipts["checkout"], "payment_receipt": receipts["payment"],
       "keys": {k: pub[k] for k in ("user", "merchant", "psp")}, "sdk_verdicts": sdk}
s = json.dumps(doc, indent=1, ensure_ascii=False) + "\n"
assert not any(json.loads(k.export_private())["d"] in s for k in key.values())
with open(out, "w", encoding="utf-8", newline="\n") as f:
    f.write(s)

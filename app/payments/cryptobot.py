import os
from typing import Any, Dict, Optional

import httpx

CRYPTO_PAY_API_URL = "https://pay.crypt.bot/api"


class CryptoBotClient:
    """Клиент для приёма оплаты в USDT через @CryptoBot (Crypto Pay API)."""

    def __init__(self, api_token: Optional[str] = None, testnet: bool = False) -> None:
        self.api_token = (api_token or os.getenv("CRYPTOBOT_API_TOKEN", "")).strip()
        self.base_url = "https://testnet-pay.crypt.bot/api" if testnet else CRYPTO_PAY_API_URL

    @property
    def is_configured(self) -> bool:
        return bool(self.api_token)

    def _headers(self) -> Dict[str, str]:
        return {"Crypto-Pay-API-Token": self.api_token}

    async def create_invoice(
        self,
        amount_usd: float,
        description: str,
        payload: str = "",
        asset: str = "USDT",
    ) -> Optional[Dict[str, Any]]:
        """Создаёт счёт на оплату в USDT и возвращает данные (invoice_id, bot_invoice_url)."""
        if not self.is_configured:
            return None
        body = {
            "asset": asset,
            "amount": f"{amount_usd:.2f}",
            "description": description[:1024],
            "payload": payload[:4096],
            "allow_comments": False,
            "allow_anonymous": True,
        }
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                f"{self.base_url}/createInvoice",
                headers=self._headers(),
                json=body,
            )
            if resp.status_code == 200:
                data = resp.json()
                if data.get("ok"):
                    return data.get("result")
        return None

    async def get_invoice_status(self, invoice_id: int) -> Optional[str]:
        """Возвращает статус счёта ('active', 'paid', 'expired') или None при ошибке."""
        if not self.is_configured:
            return None
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(
                f"{self.base_url}/getInvoices",
                headers=self._headers(),
                params={"invoice_ids": str(invoice_id)},
            )
            if resp.status_code == 200:
                data = resp.json()
                items = data.get("result", {}).get("items", [])
                if items:
                    return items[0].get("status")
        return None

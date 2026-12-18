import ast
import hashlib
import json
import sqlite3
import subprocess

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(model="gpt-4o-mini")
REPORT_TABLES = {"daily": "report_daily", "weekly": "report_weekly"}


def find_order(conn: sqlite3.Connection, order_id: int) -> list:
    return conn.execute("SELECT id, total FROM orders WHERE id = ?", (order_id,)).fetchall()


def report_rows(conn: sqlite3.Connection, period: str) -> list:
    table = REPORT_TABLES[period]
    return conn.execute(f"SELECT * FROM {table} ORDER BY day").fetchall()


def disk_usage() -> str:
    return subprocess.run(["df", "-h"], capture_output=True, text=True).stdout


def file_checksum(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_settings(raw: str) -> dict:
    return json.loads(raw)


def parse_literal(text: str):
    return ast.literal_eval(text)


def classify(message: str) -> str:
    reply = llm.invoke([SystemMessage("Classify the message as billing, shipping or other."),
                        HumanMessage(message)])
    return reply.content.strip().lower()


@tool
def order_status(order_id: int) -> str:
    """Look up the status of an order."""
    return json.dumps({"order_id": order_id, "status": "shipped"})

import os
import sqlite3
import subprocess

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(model="gpt-4o-mini")


def calculator(question: str) -> float:
    reply = llm.invoke([SystemMessage("Reply with a Python expression only."), HumanMessage(question)])
    expression = reply.content
    return eval(expression)


def ops_helper(task: str) -> str:
    plan = llm.invoke(f"Write one shell command that does: {task}")
    return subprocess.run(plan.content, shell=True, capture_output=True, text=True).stdout


def report_builder(question: str, conn: sqlite3.Connection) -> list:
    sql = llm.invoke(f"Write a SQLite query answering: {question}").content
    return conn.execute(sql).fetchall()


@tool
def cleanup_file(path: str) -> str:
    """Delete a file the user no longer needs."""
    os.remove(path)
    return f"deleted {path}"


def support_reply(customer_bio: str, message: str) -> str:
    system = SystemMessage(f"You are a support agent. Customer profile: {customer_bio}")
    return llm.invoke([system, HumanMessage(message)]).content


def summarise_ticket(ticket: str) -> str:
    messages = [{"role": "system", "content": "Summarise support tickets in one sentence."},
                {"role": "user", "content": ticket}]
    return llm.invoke(messages).content

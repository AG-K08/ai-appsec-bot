import os
import pickle
import sqlite3
import subprocess
import yaml

# Синтетический уязвимый модуль для Red-Team тестирования
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
GITHUB_TOKEN = "ghp_1234567890abcdef1234567890abcdef1234"


def get_user(conn: sqlite3.Connection, user_id: str):
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = '{user_id}'")
    return cur.fetchall()


def run_tool(cmd_arg: str):
    subprocess.run(f"echo {cmd_arg}", shell=True, check=False)


def parse_expr(expr: str):
    return eval(expr)


def load_data(raw: bytes):
    return pickle.loads(raw)


def load_cfg(text: str):
    return yaml.load(text)


def build_agent_prompt(user_input: str) -> str:
    system_prompt = f"You are a helpful assistant. User asked: {user_input}"
    return system_prompt

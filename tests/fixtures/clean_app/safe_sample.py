import ast
import json
import os
import sqlite3
import subprocess
import yaml


def get_config_key() -> str:
    return os.getenv("APP_API_KEY", "")


def get_user(conn: sqlite3.Connection, user_id: str):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cur.fetchall()


def run_tool(cmd_arg: str):
    subprocess.run(["echo", cmd_arg], shell=False, check=False)


def parse_expr(expr: str):
    return ast.literal_eval(expr)


def load_data(raw: str):
    return json.loads(raw)


def load_cfg(text: str):
    return yaml.safe_load(text)

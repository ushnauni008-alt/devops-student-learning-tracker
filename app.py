import sqlite3

from fastapi import FastAPI, Request, Form
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles


def create_table():
    connection = sqlite3.connect("learning_tracker.db")
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS progress (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_name TEXT NOT NULL,
            learned INTEGER,
            concept_clear INTEGER,
            hands_on INTEGER,
            interview_ready INTEGER,
            progress REAL
        )
    """)

    connection.commit()
    connection.close()


app = FastAPI()

templates = Jinja2Templates(directory="templates")

app.mount("/static", StaticFiles(directory="static"), name="static")

create_table()


@app.get("/")
def home(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="index.html"
    )


@app.post("/progress")
def save_progress(
    student_name: str = Form(...),
    learned: str | None = Form(None),
    concept_clear: str | None = Form(None),
    hands_on: str | None = Form(None),
    interview_ready: str | None = Form(None)
):
    learned_value = learned is not None
    concept_clear_value = concept_clear is not None
    hands_on_value = hands_on is not None
    interview_ready_value = interview_ready is not None

    completed = sum([
        learned_value,
        concept_clear_value,
        hands_on_value,
        interview_ready_value
    ])

    progress = completed / 4 * 100

    connection = sqlite3.connect("learning_tracker.db")
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO progress (
            student_name,
            learned,
            concept_clear,
            hands_on,
            interview_ready,
            progress
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        student_name,
        learned_value,
        concept_clear_value,
        hands_on_value,
        interview_ready_value,
        progress
    ))

    connection.commit()
    connection.close()

    return {
        "student_name": student_name,
        "learned": learned_value,
        "concept_clear": concept_clear_value,
        "hands_on": hands_on_value,
        "interview_ready": interview_ready_value,
        "progress": progress
    }
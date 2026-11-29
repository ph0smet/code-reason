from flask import Flask, Blueprint
from fastapi import FastAPI, APIRouter

flask_app = Flask(__name__)
blueprint = Blueprint("api", __name__)
api = FastAPI()
router = APIRouter(prefix="/v1")

@flask_app.route("/hello", methods=["GET", "POST"])
def flask_hello():
    return "hello"

@blueprint.route("/blue")
def flask_blue():
    return "blue"

@api.get("/items/{id}")
def fastapi_item(id: str):
    return id

@router.post("/create")
def fastapi_create():
    return "ok"

@api.api_route("/multi", methods=["PUT", "PATCH"])
def fastapi_multi():
    return "ok"

def plain(request):
    return request

from flask import Flask, Blueprint
from fastapi import FastAPI, APIRouter
from . import api_routes

flask_app = Flask(__name__)
blueprint = Blueprint("api", __name__, url_prefix="/api")
flask_app.register_blueprint(blueprint)
mounted = Blueprint("mounted", __name__, url_prefix="/constructor")
flask_app.register_blueprint(mounted, url_prefix="/mounted")
api = FastAPI()
router = APIRouter(prefix="/v1")
api.include_router(router, prefix="/api")
api.include_router(api_routes.router, prefix="/api")

@flask_app.route("/hello", methods=["GET", "POST"])
def flask_hello():
    return "hello"

@blueprint.route("/blue")
def flask_blue():
    return "blue"

@mounted.route("/child")
def flask_mounted():
    return "mounted"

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

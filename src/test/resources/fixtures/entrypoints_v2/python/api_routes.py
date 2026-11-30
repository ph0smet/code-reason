from fastapi import APIRouter

router = APIRouter(prefix="/items")

@router.get("/{item_id}")
def router_item(item_id: str):
    return item_id

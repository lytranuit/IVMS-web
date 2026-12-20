from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.csrf import require_csrf
from app.core.database import get_db
from app.core.deps import require_role
from app.models.user import User
from app.services import audit_service, folder_service

router = APIRouter(prefix="/api/v1/folders", tags=["Person Folders"])

ANY_ROLE = ("ADMIN", "HR", "VIEWER")


class FolderIn(BaseModel):
    name: str | None = None
    parent_id: int | None = None
    description: str | None = None
    sort_order: int | None = 0


class FolderMoveIn(BaseModel):
    parent_id: int | None = None


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _folder_dict(f) -> dict:
    return {
        "id": f.id, "name": f.name, "parent_id": f.parent_id,
        "sort_order": f.sort_order, "description": f.description,
    }


@router.get("/tree")
async def folder_tree(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    await folder_service.ensure_default_folder(db)
    data = await folder_service.get_tree(db)
    return {
        "tree": data["tree"],
        "unclassified_count": data["unclassified_count"],
        "total_count": data["total_count"],
        "folders": [_folder_dict(f) for f in data["folders"]],
    }


@router.get("")
async def list_folders(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    await folder_service.ensure_default_folder(db)
    data = await folder_service.get_tree(db)
    return folder_service.flatten_tree(data["tree"])


@router.post("", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_csrf)])
async def create_folder(
    body: FolderIn, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    try:
        folder = await folder_service.create_folder(
            db, body.name or "", body.parent_id, body.description, body.sort_order or 0
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(db, current_user.username, "FOLDER_CREATE", "folder", str(folder.id),
                            folder.name, _ip(request))
    await db.commit()
    return _folder_dict(folder)


@router.put("/{folder_id}", dependencies=[Depends(require_csrf)])
async def update_folder(
    folder_id: int, body: FolderIn, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    try:
        folder = await folder_service.update_folder(
            db, folder_id, body.model_dump(exclude_unset=True)
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if folder is None:
        raise HTTPException(status_code=404, detail="Folder not found")
    await audit_service.log(db, current_user.username, "FOLDER_UPDATE", "folder", str(folder.id),
                            folder.name, _ip(request))
    await db.commit()
    return _folder_dict(folder)


@router.post("/{folder_id}/move", dependencies=[Depends(require_csrf)])
async def move_folder(
    folder_id: int, body: FolderMoveIn, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    try:
        folder = await folder_service.move_folder(db, folder_id, body.parent_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if folder is None:
        raise HTTPException(status_code=404, detail="Folder not found")
    await audit_service.log(db, current_user.username, "FOLDER_MOVE", "folder", str(folder.id),
                            f"-> parent {folder.parent_id}", _ip(request))
    await db.commit()
    return _folder_dict(folder)


@router.delete("/{folder_id}", dependencies=[Depends(require_csrf)])
async def delete_folder(
    folder_id: int, request: Request, force: bool = False,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    try:
        result = await folder_service.delete_folder(db, folder_id, force=force)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(db, current_user.username, "FOLDER_DELETE", "folder", str(folder_id),
                            str(result), _ip(request))
    await db.commit()
    return {"status": "ok", **result}

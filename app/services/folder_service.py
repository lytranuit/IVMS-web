from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.person import Person
from app.models.person_folder import PersonFolder

DEFAULT_FOLDER_NAME = "Chưa phân loại"


async def ensure_default_folder(db: AsyncSession) -> PersonFolder:
    result = await db.execute(select(PersonFolder).where(PersonFolder.name == DEFAULT_FOLDER_NAME))
    folder = result.scalars().first()
    if folder is not None:
        return folder
    folder = PersonFolder(name=DEFAULT_FOLDER_NAME, parent_id=None, sort_order=0,
                          description="Thư mục mặc định cho người chưa phân loại")
    db.add(folder)
    await db.flush()
    await db.refresh(folder)
    return folder


async def ensure_area_folders(db: AsyncSession) -> int:
    """Idempotently ensure top-level PersonFolders matching the 7 factory areas."""
    from app.services.factory_catalog import AREA_NAMES

    created = 0
    for idx, area_name in enumerate(AREA_NAMES, start=1):
        existing = (await db.execute(
            select(PersonFolder).where(PersonFolder.name == area_name, PersonFolder.parent_id.is_(None))
        )).scalars().first()
        if existing is not None:
            continue
        db.add(PersonFolder(
            name=area_name,
            parent_id=None,
            sort_order=idx,
            description=f"Thư mục khu vực: {area_name}",
        ))
        created += 1
    if created:
        await db.flush()
    return created


async def get_folder(db: AsyncSession, folder_id: int) -> PersonFolder | None:
    return await db.get(PersonFolder, folder_id)


async def list_folders(db: AsyncSession) -> list[PersonFolder]:
    result = await db.execute(
        select(PersonFolder).order_by(PersonFolder.sort_order, PersonFolder.name)
    )
    return list(result.scalars().all())


async def get_tree(db: AsyncSession) -> dict:
    folders = await list_folders(db)
    counts_result = await db.execute(
        select(Person.folder_id, func.count(Person.id)).group_by(Person.folder_id)
    )
    direct_counts = {row[0]: row[1] for row in counts_result.all()}
    by_parent: dict[int | None, list[PersonFolder]] = {}
    for f in folders:
        by_parent.setdefault(f.parent_id, []).append(f)

    def build(parent_id: int | None, depth: int = 0) -> list[dict]:
        out = []
        for f in by_parent.get(parent_id, []):
            children = build(f.id, depth + 1)
            own = direct_counts.get(f.id, 0)
            total = own + sum(c["total_count"] for c in children)
            out.append({
                "id": f.id, "name": f.name, "parent_id": f.parent_id,
                "sort_order": f.sort_order, "description": f.description,
                "depth": depth, "person_count": own, "total_count": total,
                "children": children,
            })
        return out

    tree = build(None, 0)
    unclassified = direct_counts.get(None, 0)
    return {
        "folders": folders,
        "tree": tree,
        "direct_counts": direct_counts,
        "unclassified_count": unclassified,
        "total_count": sum(direct_counts.values()),
    }


def flatten_tree(tree: list[dict]) -> list[dict]:
    out: list[dict] = []
    for node in tree:
        out.append(node)
        out.extend(flatten_tree(node["children"]))
    return out


async def list_flat(db: AsyncSession) -> list[dict]:
    data = await get_tree(db)
    return flatten_tree(data["tree"])


async def create_folder(db: AsyncSession, name: str, parent_id: int | None = None,
                        description: str | None = None, sort_order: int = 0) -> PersonFolder:
    name = (name or "").strip()
    if not name:
        raise ValueError("Tên thư mục là bắt buộc")
    if parent_id is not None:
        parent = await db.get(PersonFolder, parent_id)
        if parent is None:
            raise ValueError("Thư mục cha không tồn tại")
    folder = PersonFolder(name=name, parent_id=parent_id, description=description,
                          sort_order=int(sort_order or 0))
    db.add(folder)
    await db.flush()
    await db.refresh(folder)
    return folder


async def _is_descendant(db: AsyncSession, candidate_id: int, folder_id: int) -> bool:
    current_id: int | None = candidate_id
    seen: set[int] = set()
    while current_id is not None and current_id not in seen:
        if current_id == folder_id:
            return True
        seen.add(current_id)
        current = await db.get(PersonFolder, current_id)
        if current is None:
            break
        current_id = current.parent_id
    return False


async def update_folder(db: AsyncSession, folder_id: int, data: dict) -> PersonFolder | None:
    folder = await db.get(PersonFolder, folder_id)
    if folder is None:
        return None
    if "name" in data:
        name = (data.get("name") or "").strip()
        if not name:
            raise ValueError("Tên thư mục là bắt buộc")
        folder.name = name
    if "description" in data:
        folder.description = data.get("description")
    if "sort_order" in data:
        try:
            folder.sort_order = int(data.get("sort_order") or 0)
        except (TypeError, ValueError):
            pass
    if "parent_id" in data:
        new_parent = data.get("parent_id")
        if new_parent is not None:
            new_parent = int(new_parent)
            if new_parent == folder_id:
                raise ValueError("Không thể chọn chính thư mục làm cha")
            parent = await db.get(PersonFolder, new_parent)
            if parent is None:
                raise ValueError("Thư mục cha không tồn tại")
            if await _is_descendant(db, new_parent, folder_id):
                raise ValueError("Không thể di chuyển thư mục vào thư mục con của nó")
        folder.parent_id = new_parent
    await db.flush()
    await db.refresh(folder)
    return folder


async def move_folder(db: AsyncSession, folder_id: int, new_parent_id: int | None) -> PersonFolder | None:
    return await update_folder(db, folder_id, {"parent_id": new_parent_id})


async def _collect_descendants(db: AsyncSession, folder_id: int) -> list[int]:
    ids = [folder_id]
    queue = [folder_id]
    while queue:
        current = queue.pop(0)
        result = await db.execute(select(PersonFolder).where(PersonFolder.parent_id == current))
        for child in result.scalars().all():
            if child.id not in ids:
                ids.append(child.id)
                queue.append(child.id)
    return ids


async def delete_folder(db: AsyncSession, folder_id: int, force: bool = False) -> dict:
    folder = await db.get(PersonFolder, folder_id)
    if folder is None:
        raise ValueError("Thư mục không tồn tại")
    if folder.name == DEFAULT_FOLDER_NAME and folder.parent_id is None:
        raise ValueError("Không thể xóa thư mục mặc định")
    child_count = (await db.execute(
        select(func.count(PersonFolder.id)).where(PersonFolder.parent_id == folder_id)
    )).scalar() or 0
    person_count = (await db.execute(
        select(func.count(Person.id)).where(Person.folder_id == folder_id)
    )).scalar() or 0
    if (child_count or person_count) and not force:
        raise ValueError(
            f"Thư mục còn {child_count} thư mục con và {person_count} người. "
            "Dùng force=true để xóa kèm hoặc di chuyển dữ liệu trước."
        )
    ids = await _collect_descendants(db, folder_id)
    deleted_persons = 0
    if force:
        persons = (await db.execute(select(Person).where(Person.folder_id.in_(ids)))).scalars().all()
        for p in persons:
            await db.delete(p)
            deleted_persons += 1
    else:
        # empty folder only (no children, no persons)
        pass
    # Delete deepest first to satisfy parent FK references
    for fid in reversed(ids):
        obj = await db.get(PersonFolder, fid)
        if obj is not None:
            await db.delete(obj)
    await db.flush()
    return {"deleted_folders": len(ids), "deleted_persons": deleted_persons}

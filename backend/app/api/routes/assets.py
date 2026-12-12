from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.database.session import get_db
from app.models.identity_and_assets import Asset, User
from app.schemas.assets_and_software import AssetCreate, AssetRead, AssetUpdate

router = APIRouter(
    prefix="/api/v1/assets",
    tags=["Assets"],
)


def get_owned_asset(asset_id: int, db: Session, current_user: User) -> Asset:
    asset = (
        db.query(Asset)
        .filter(Asset.id == asset_id, Asset.owner_id == current_user.id)
        .first()
    )
    if asset is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Asset not found",
        )
    return asset


@router.post("", response_model=AssetRead, status_code=status.HTTP_201_CREATED)
def create_asset(
    asset_data: AssetCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    payload = asset_data.model_dump(exclude={"owner_id"})
    asset = Asset(**payload, owner_id=current_user.id)
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


@router.get("", response_model=list[AssetRead])
def get_assets(
    search: str | None = Query(default=None, min_length=1, max_length=255),
    asset_type: str | None = Query(default=None, max_length=100),
    environment: str | None = Query(default=None, max_length=50),
    criticality: str | None = Query(default=None, max_length=50),
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(Asset).filter(Asset.owner_id == current_user.id)

    if search:
        term = f"%{search.strip()}%"
        query = query.filter(
            or_(
                Asset.name.ilike(term),
                Asset.hostname.ilike(term),
                Asset.ip_address.ilike(term),
            )
        )
    if asset_type:
        query = query.filter(Asset.asset_type == asset_type)
    if environment:
        query = query.filter(Asset.environment == environment)
    if criticality:
        query = query.filter(Asset.criticality == criticality)

    return query.order_by(Asset.id.desc()).offset(skip).limit(limit).all()


@router.get("/{asset_id}", response_model=AssetRead)
def get_asset(
    asset_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return get_owned_asset(asset_id, db, current_user)


@router.patch("/{asset_id}", response_model=AssetRead)
def patch_asset(
    asset_id: int,
    asset_data: AssetUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    asset = get_owned_asset(asset_id, db, current_user)
    updates = asset_data.model_dump(exclude_unset=True)
    if not updates:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="At least one asset field must be provided",
        )
    for field, value in updates.items():
        setattr(asset, field, value)
    db.commit()
    db.refresh(asset)
    return asset


@router.put("/{asset_id}", response_model=AssetRead)
def update_asset(
    asset_id: int,
    asset_data: AssetCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    asset = get_owned_asset(asset_id, db, current_user)
    updates = asset_data.model_dump(exclude={"owner_id"})
    for field, value in updates.items():
        setattr(asset, field, value)
    db.commit()
    db.refresh(asset)
    return asset


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asset(
    asset_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    asset = get_owned_asset(asset_id, db, current_user)
    db.delete(asset)
    db.commit()
    return None

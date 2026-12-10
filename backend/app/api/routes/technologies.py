
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.database.session import get_db
from app.models.identity_and_assets import Asset, SoftwareVersion, Technology, User
from app.schemas.assets_and_software import (
    SoftwareVersionCreate,
    SoftwareVersionRead,
    TechnologyCreate,
    TechnologyRead,
)

router = APIRouter(
    prefix="/api/v1",
    tags=["Technologies and Software Versions"],
)


# ==================== TECHNOLOGIES ====================

@router.post(
    "/technologies",
    response_model=TechnologyRead,
    status_code=status.HTTP_201_CREATED,
)
def create_technology(
    technology_data: TechnologyCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    existing = (
        db.query(Technology)
        .filter(Technology.name == technology_data.name)
        .first()
    )

    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Technology already exists",
        )

    technology = Technology(**technology_data.model_dump())

    db.add(technology)
    db.commit()
    db.refresh(technology)

    return technology


@router.get(
    "/technologies",
    response_model=list[TechnologyRead],
)
def get_technologies(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return db.query(Technology).order_by(Technology.id.desc()).all()


@router.get(
    "/technologies/{technology_id}",
    response_model=TechnologyRead,
)
def get_technology(
    technology_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    technology = db.query(Technology).filter(
        Technology.id == technology_id
    ).first()

    if technology is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Technology not found",
        )

    return technology


@router.put(
    "/technologies/{technology_id}",
    response_model=TechnologyRead,
)
def update_technology(
    technology_id: int,
    technology_data: TechnologyCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    technology = db.query(Technology).filter(
        Technology.id == technology_id
    ).first()

    if technology is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Technology not found",
        )

    duplicate = (
        db.query(Technology)
        .filter(
            Technology.name == technology_data.name,
            Technology.id != technology_id,
        )
        .first()
    )

    if duplicate:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Technology name already exists",
        )

    for field, value in technology_data.model_dump().items():
        setattr(technology, field, value)

    db.commit()
    db.refresh(technology)

    return technology


@router.delete(
    "/technologies/{technology_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_technology(
    technology_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    technology = db.query(Technology).filter(
        Technology.id == technology_id
    ).first()

    if technology is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Technology not found",
        )

    if technology.versions:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot delete technology while software versions reference it",
        )

    db.delete(technology)
    db.commit()


# ==================== SOFTWARE VERSIONS ====================

@router.post(
    "/software-versions",
    response_model=SoftwareVersionRead,
    status_code=status.HTTP_201_CREATED,
)
def create_software_version(
    version_data: SoftwareVersionCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    asset = db.query(Asset).filter(
        Asset.id == version_data.asset_id,
        Asset.owner_id == current_user.id,
    ).first()

    if asset is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Asset not found",
        )

    technology = db.query(Technology).filter(
        Technology.id == version_data.technology_id
    ).first()

    if technology is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Technology not found",
        )

    software_version = SoftwareVersion(**version_data.model_dump())

    db.add(software_version)
    db.commit()
    db.refresh(software_version)

    return software_version


@router.get(
    "/software-versions",
    response_model=list[SoftwareVersionRead],
)
def get_software_versions(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return (
        db.query(SoftwareVersion)
        .join(Asset)
        .filter(Asset.owner_id == current_user.id)
        .order_by(SoftwareVersion.id.desc())
        .all()
    )


@router.get(
    "/software-versions/{version_id}",
    response_model=SoftwareVersionRead,
)
def get_software_version(
    version_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    software_version = (
        db.query(SoftwareVersion)
        .join(Asset)
        .filter(
            SoftwareVersion.id == version_id,
            Asset.owner_id == current_user.id,
        )
        .first()
    )

    if software_version is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Software version not found",
        )

    return software_version


@router.put(
    "/software-versions/{version_id}",
    response_model=SoftwareVersionRead,
)
def update_software_version(
    version_id: int,
    version_data: SoftwareVersionCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    software_version = (
        db.query(SoftwareVersion)
        .join(Asset)
        .filter(
            SoftwareVersion.id == version_id,
            Asset.owner_id == current_user.id,
        )
        .first()
    )

    if software_version is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Software version not found",
        )

    target_asset = db.query(Asset).filter(
        Asset.id == version_data.asset_id,
        Asset.owner_id == current_user.id,
    ).first()

    if target_asset is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Asset not found",
        )

    technology = db.query(Technology).filter(
        Technology.id == version_data.technology_id
    ).first()

    if technology is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Technology not found",
        )

    for field, value in version_data.model_dump().items():
        setattr(software_version, field, value)

    db.commit()
    db.refresh(software_version)

    return software_version


@router.delete(
    "/software-versions/{version_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_software_version(
    version_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    software_version = (
        db.query(SoftwareVersion)
        .join(Asset)
        .filter(
            SoftwareVersion.id == version_id,
            Asset.owner_id == current_user.id,
        )
        .first()
    )

    if software_version is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Software version not found",
        )

    db.delete(software_version)
    db.commit()

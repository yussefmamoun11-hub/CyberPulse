from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.database.session import get_db
from app.models.identity_and_assets import Asset, SoftwareVersion, Technology, User
from app.schemas.assets_and_software import (
    AssetTechnologyCreate,
    SoftwareVersionCreate,
    SoftwareVersionRead,
    TechnologyCreate,
    TechnologyRead,
    TechnologyUpdate,
    SoftwareVersionUpdate,
)

router = APIRouter(
    prefix="/api/v1",
    tags=["Technologies and Software Versions"],
)


def get_owned_asset(asset_id: int, db: Session, current_user: User) -> Asset:
    asset = db.query(Asset).filter(
        Asset.id == asset_id,
        Asset.owner_id == current_user.id,
    ).first()
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    return asset


# ==================== TECHNOLOGIES ====================

@router.post("/technologies", response_model=TechnologyRead, status_code=201)
def create_technology(
    technology_data: TechnologyCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    existing = db.query(Technology).filter(
        Technology.name == technology_data.name
    ).first()
    if existing:
        raise HTTPException(status_code=409, detail="Technology already exists")
    technology = Technology(**technology_data.model_dump())
    db.add(technology)
    db.commit()
    db.refresh(technology)
    return technology


@router.get("/technologies", response_model=list[TechnologyRead])
def get_technologies(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return db.query(Technology).order_by(Technology.id.desc()).all()


@router.get("/technologies/{technology_id}", response_model=TechnologyRead)
def get_technology(
    technology_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    technology = db.query(Technology).filter(
        Technology.id == technology_id
    ).first()
    if technology is None:
        raise HTTPException(status_code=404, detail="Technology not found")
    return technology


@router.put("/technologies/{technology_id}", response_model=TechnologyRead)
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
        raise HTTPException(status_code=404, detail="Technology not found")

    duplicate = db.query(Technology).filter(
        Technology.name == technology_data.name,
        Technology.id != technology_id,
    ).first()
    if duplicate:
        raise HTTPException(status_code=409, detail="Technology name already exists")

    for field, value in technology_data.model_dump().items():
        setattr(technology, field, value)
    db.commit()
    db.refresh(technology)
    return technology


@router.patch("/technologies/{technology_id}", response_model=TechnologyRead)
def patch_technology(
    technology_id: int,
    technology_data: TechnologyUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    technology = db.query(Technology).filter(
        Technology.id == technology_id
    ).first()
    if technology is None:
        raise HTTPException(status_code=404, detail="Technology not found")

    updates = technology_data.model_dump(exclude_unset=True)
    if not updates:
        raise HTTPException(
            status_code=422,
            detail="At least one technology field must be provided",
        )

    merged = {
        "name": technology.name,
        "vendor": technology.vendor,
        "category": technology.category,
        "cpe_prefix": technology.cpe_prefix,
    }
    merged.update(updates)
    validated = TechnologyCreate.model_validate(merged)

    duplicate = db.query(Technology).filter(
        Technology.name == validated.name,
        Technology.id != technology_id,
    ).first()
    if duplicate:
        raise HTTPException(status_code=409, detail="Technology name already exists")

    for field, value in updates.items():
        setattr(technology, field, value)
    db.commit()
    db.refresh(technology)
    return technology


@router.delete("/technologies/{technology_id}", status_code=204)
def delete_technology(
    technology_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    technology = db.query(Technology).filter(
        Technology.id == technology_id
    ).first()
    if technology is None:
        raise HTTPException(status_code=404, detail="Technology not found")
    if technology.versions:
        raise HTTPException(
            status_code=409,
            detail="Cannot delete technology while software versions reference it",
        )
    db.delete(technology)
    db.commit()
    return None


# ==================== ASSET-TECHNOLOGY ASSOCIATIONS ====================

@router.post(
    "/assets/{asset_id}/technologies",
    response_model=SoftwareVersionRead,
    status_code=201,
)
def add_asset_technology(
    asset_id: int,
    association: AssetTechnologyCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    get_owned_asset(asset_id, db, current_user)
    technology = db.query(Technology).filter(
        Technology.id == association.technology_id
    ).first()
    if technology is None:
        raise HTTPException(status_code=404, detail="Technology not found")

    existing = db.query(SoftwareVersion).filter(
        SoftwareVersion.asset_id == asset_id,
        SoftwareVersion.technology_id == association.technology_id,
        SoftwareVersion.version == association.version,
    ).first()
    if existing:
        raise HTTPException(
            status_code=409,
            detail="This technology version is already associated with the asset",
        )

    version = SoftwareVersion(
        asset_id=asset_id,
        technology_id=association.technology_id,
        version=association.version,
        cpe=association.cpe,
        install_path=association.install_path,
    )
    db.add(version)
    db.commit()
    db.refresh(version)
    return version


@router.get(
    "/assets/{asset_id}/technologies",
    response_model=list[SoftwareVersionRead],
)
def get_asset_technologies(
    asset_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    get_owned_asset(asset_id, db, current_user)
    return (
        db.query(SoftwareVersion)
        .filter(SoftwareVersion.asset_id == asset_id)
        .order_by(SoftwareVersion.id.desc())
        .all()
    )


@router.delete(
    "/assets/{asset_id}/technologies/{technology_id}",
    status_code=204,
)
def remove_asset_technology(
    asset_id: int,
    technology_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    get_owned_asset(asset_id, db, current_user)
    versions = db.query(SoftwareVersion).filter(
        SoftwareVersion.asset_id == asset_id,
        SoftwareVersion.technology_id == technology_id,
    ).all()
    if not versions:
        raise HTTPException(status_code=404, detail="Asset technology association not found")
    for version in versions:
        db.delete(version)
    db.commit()
    return None


# ==================== SOFTWARE VERSIONS ====================

@router.post("/software-versions", response_model=SoftwareVersionRead, status_code=201)
def create_software_version(
    version_data: SoftwareVersionCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    asset = get_owned_asset(version_data.asset_id, db, current_user)
    technology = db.query(Technology).filter(
        Technology.id == version_data.technology_id
    ).first()
    if technology is None:
        raise HTTPException(status_code=404, detail="Technology not found")
    software_version = SoftwareVersion(**version_data.model_dump())
    db.add(software_version)
    db.commit()
    db.refresh(software_version)
    return software_version


@router.get("/software-versions", response_model=list[SoftwareVersionRead])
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


@router.get("/software-versions/{version_id}", response_model=SoftwareVersionRead)
def get_software_version(
    version_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    version = (
        db.query(SoftwareVersion)
        .join(Asset)
        .filter(
            SoftwareVersion.id == version_id,
            Asset.owner_id == current_user.id,
        )
        .first()
    )
    if version is None:
        raise HTTPException(status_code=404, detail="Software version not found")
    return version


@router.put("/software-versions/{version_id}", response_model=SoftwareVersionRead)
def update_software_version(
    version_id: int,
    version_data: SoftwareVersionCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    version = (
        db.query(SoftwareVersion)
        .join(Asset)
        .filter(
            SoftwareVersion.id == version_id,
            Asset.owner_id == current_user.id,
        )
        .first()
    )
    if version is None:
        raise HTTPException(status_code=404, detail="Software version not found")

    get_owned_asset(version_data.asset_id, db, current_user)
    technology = db.query(Technology).filter(
        Technology.id == version_data.technology_id
    ).first()
    if technology is None:
        raise HTTPException(status_code=404, detail="Technology not found")

    for field, value in version_data.model_dump().items():
        setattr(version, field, value)
    db.commit()
    db.refresh(version)
    return version


@router.patch("/software-versions/{version_id}", response_model=SoftwareVersionRead)
def patch_software_version(
    version_id: int,
    version_data: SoftwareVersionUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    version = (
        db.query(SoftwareVersion)
        .join(Asset)
        .filter(
            SoftwareVersion.id == version_id,
            Asset.owner_id == current_user.id,
        )
        .first()
    )
    if version is None:
        raise HTTPException(status_code=404, detail="Software version not found")

    updates = version_data.model_dump(exclude_unset=True)
    if not updates:
        raise HTTPException(
            status_code=422,
            detail="At least one software version field must be provided",
        )

    merged = {
        "asset_id": version.asset_id,
        "technology_id": version.technology_id,
        "version": version.version,
        "cpe": version.cpe,
        "install_path": version.install_path,
    }
    merged.update(updates)
    validated = SoftwareVersionCreate.model_validate(merged)

    get_owned_asset(validated.asset_id, db, current_user)
    technology = db.query(Technology).filter(
        Technology.id == validated.technology_id
    ).first()
    if technology is None:
        raise HTTPException(status_code=404, detail="Technology not found")

    for field, value in updates.items():
        setattr(version, field, value)
    db.commit()
    db.refresh(version)
    return version


@router.delete("/software-versions/{version_id}", status_code=204)
def delete_software_version(
    version_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    version = (
        db.query(SoftwareVersion)
        .join(Asset)
        .filter(
            SoftwareVersion.id == version_id,
            Asset.owner_id == current_user.id,
        )
        .first()
    )
    if version is None:
        raise HTTPException(status_code=404, detail="Software version not found")
    db.delete(version)
    db.commit()
    return None

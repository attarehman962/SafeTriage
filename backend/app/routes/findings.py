"""Developer feedback on individual findings."""
from __future__ import annotations

from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Feedback, Finding
from ..services import finding_dict

router = APIRouter(prefix="/api/findings", tags=["findings"])


class FeedbackIn(BaseModel):
    label: Literal["tp", "fp"] = Field(description="tp = real vulnerability, fp = false positive")
    note: Optional[str] = Field(default=None, max_length=2000)


@router.post("/{finding_id}/feedback")
def set_feedback(finding_id: int, body: FeedbackIn, db: Session = Depends(get_db)):
    f = db.get(Finding, finding_id)
    if f is None:
        raise HTTPException(404, "finding not found")
    if f.feedback is None:
        f.feedback = Feedback(label=body.label, note=body.note)
    else:
        f.feedback.label = body.label
        f.feedback.note = body.note
    db.commit()
    db.refresh(f)
    return finding_dict(f)


@router.delete("/{finding_id}/feedback", status_code=204)
def clear_feedback(finding_id: int, db: Session = Depends(get_db)):
    f = db.get(Finding, finding_id)
    if f is None:
        raise HTTPException(404, "finding not found")
    if f.feedback is not None:
        db.delete(f.feedback)
        db.commit()

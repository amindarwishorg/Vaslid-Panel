-- Last failure reported by the node installer or seen at enrolment, shown
-- on the node page until the node enrols successfully.
ALTER TABLE nodes ADD COLUMN install_error TEXT NOT NULL DEFAULT '';
ALTER TABLE nodes ADD COLUMN install_error_at INTEGER NOT NULL DEFAULT 0;

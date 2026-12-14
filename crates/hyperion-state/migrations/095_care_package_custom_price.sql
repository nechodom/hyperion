-- 1 when the operator gave this one activation a price of its own instead of
-- the plan's. Re-pricing the plan for the sites already on it skips such rows,
-- so a per-site deal is not overwritten by an edit meant for everyone else.
ALTER TABLE hosting_packages ADD COLUMN price_custom INTEGER NOT NULL DEFAULT 0;

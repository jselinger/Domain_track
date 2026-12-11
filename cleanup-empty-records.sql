-- Optional: back up the database and stop scans before running.
-- Preview the number of empty current DNS record rows.
SELECT COUNT(*) AS empty_records
FROM DNS_records
WHERE JSON_TYPE(records) = 'ARRAY' AND JSON_LENGTH(records) = 0;

-- Remove only empty current record arrays. History is retained.
DELETE FROM DNS_records
WHERE JSON_TYPE(records) = 'ARRAY' AND JSON_LENGTH(records) = 0;

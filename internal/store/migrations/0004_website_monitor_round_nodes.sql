CREATE TABLE website_monitor_round_nodes (
    monitor_id INTEGER NOT NULL REFERENCES website_monitors(id) ON DELETE CASCADE,
    checked_at TEXT NOT NULL,
    nodes TEXT NOT NULL,
    PRIMARY KEY (monitor_id, checked_at)
);

INSERT INTO website_monitor_round_nodes (monitor_id, checked_at, nodes)
SELECT monitor.id, json_extract(monitor.snapshot, '$.checked_at'), json_extract(monitor.snapshot, '$.nodes')
FROM website_monitors AS monitor
WHERE json_type(monitor.snapshot, '$.nodes') = 'array'
  AND EXISTS (
      SELECT 1 FROM json_each(monitor.history) AS round
      WHERE json_extract(round.value, '$.checked_at') = json_extract(monitor.snapshot, '$.checked_at')
  );

CREATE TRIGGER website_monitor_prune_round_nodes
AFTER UPDATE OF history ON website_monitors
WHEN NEW.history <> OLD.history
BEGIN
    DELETE FROM website_monitor_round_nodes
    WHERE monitor_id = NEW.id
      AND checked_at NOT IN (SELECT json_extract(value, '$.checked_at') FROM json_each(NEW.history));
END;

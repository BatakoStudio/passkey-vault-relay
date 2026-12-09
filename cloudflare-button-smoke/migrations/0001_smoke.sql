CREATE TABLE smoke_ready (id INTEGER PRIMARY KEY CHECK(id = 1), ready INTEGER NOT NULL CHECK(ready = 1));
INSERT INTO smoke_ready (id, ready) VALUES (1, 1);

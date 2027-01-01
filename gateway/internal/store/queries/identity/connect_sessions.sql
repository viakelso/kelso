-- name: ManagingAppConnectSettings :one
SELECT settings FROM managing_app_connect WHERE app_id = @app_id;

-- name: SetManagingAppConnectSettings :exec
INSERT INTO managing_app_connect (app_id, settings) VALUES (@app_id, @settings)
ON CONFLICT (app_id) DO UPDATE SET settings = excluded.settings;

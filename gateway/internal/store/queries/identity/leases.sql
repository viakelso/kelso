-- The gateway processes that run on this database (16 Background work, gateway_leases), by the database's clock.

-- name: HoldGatewayLease :exec
INSERT INTO gateway_leases (instance, until) VALUES (@instance, clock_timestamp() + make_interval(secs => @secs::float8))
ON CONFLICT (instance) DO UPDATE SET until = EXCLUDED.until;

-- name: LiveGatewayLeases :many
SELECT instance FROM gateway_leases WHERE until > clock_timestamp();

-- name: EndGatewayLease :exec
DELETE FROM gateway_leases WHERE instance = @instance;

-- name: DropDeadGatewayLeases :exec
DELETE FROM gateway_leases WHERE until < clock_timestamp() - interval '1 day';

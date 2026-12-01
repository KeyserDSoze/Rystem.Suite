-- Atomic admission across all three fixed windows on one Valkey primary.
-- Denial does not consume any budget or extend any window.
local counts = {}
local wait = 0
for i = 1, 3 do
    local max = tonumber(ARGV[2*i-1])
    local window = tonumber(ARGV[2*i])
    local raw = redis.call('GET', KEYS[i])
    if raw then
        local n = tonumber(raw)
        local ttl = redis.call('PTTL', KEYS[i])
        if not n or n < 1 or n > 1000000 or n ~= math.floor(n)
            or tostring(n) ~= raw or ttl < 0 or ttl > window then
            return redis.error_reply('invalid security counter')
        end
        counts[i] = n
        if n >= max then
            wait = math.max(wait, math.max(1, ttl))
        end
    else
        counts[i] = 0
    end
end
if wait > 0 then return {0, wait} end
for i = 1, 3 do
    if counts[i] == 0 then
        redis.call('SET', KEYS[i], '1', 'PX', ARGV[2*i])
    else
        redis.call('INCR', KEYS[i])
    end
end
return {1, 0}

-- Xoay refresh token nguyên tử.
-- KEYS[1] token đang trình (active)   KEYS[2] token đã dùng (used)   KEYS[3] cờ grace   KEYS[4] token mới (active)
-- ARGV[1] TTL token (giây)            ARGV[2] grace (giây)
-- Trả {OUTCOME, data?}: OK | GRACE | REUSED | UNKNOWN.
-- Lưu ý: nhiều khoá khác slot nên chỉ chạy được trên Redis đơn/sentinel. Nếu chuyển cluster, gắn hash tag theo sid.
local data = redis.call('GET', KEYS[1])
if data then
  redis.call('DEL', KEYS[1])
  redis.call('SET', KEYS[2], data, 'EX', ARGV[1])
  redis.call('SET', KEYS[3], '1', 'EX', ARGV[2])
  redis.call('SET', KEYS[4], data, 'EX', ARGV[1])
  return {'OK', data}
end
local used = redis.call('GET', KEYS[2])
if not used then
  return {'UNKNOWN'}
end
if redis.call('EXISTS', KEYS[3]) == 1 then
  redis.call('SET', KEYS[4], used, 'EX', ARGV[1])
  return {'GRACE', used}
end
return {'REUSED', used}

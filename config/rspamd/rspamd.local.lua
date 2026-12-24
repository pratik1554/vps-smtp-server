-- From: header authorization for authenticated submissions.
--
-- The admin API pushes one line per enabled account into from_auth.map:
--
--     username domain1,domain2,...
--
-- The mail agent regenerates the map on every reconciliation. A user missing
-- from the map, a user with an empty domain list, an empty or unparseable
-- From: header, and any From: domain outside the account's list are rejected.
-- The check runs as a prefilter so it happens before DKIM signing, and the
-- dkim_signing configuration refuses mismatches as a second line of defense.
--
-- A message without a From: header never reaches this rule: Postfix's cleanup
-- server fills one in from the envelope sender, which the policy service has
-- already checked against the account.

local lua_util = require "lua_util"

local from_auth_map = rspamd_config:add_map{
  type = 'hash',
  url = '/etc/rspamd/from_auth.map',
  description = 'Allowed From header domains per authenticated submission account',
}

local function reject(task, message)
  task:set_pre_result({
    action = 'reject',
    message = message,
    module = 'from_auth',
    priority = lua_util.symbols_priorities.top,
  })
end

local function parse_domains(value)
  local allowed = {}
  for domain in string.gmatch(value, '[^,]+') do
    domain = string.lower(domain)
    if domain ~= '' then
      allowed[#allowed + 1] = domain
    end
  end
  return allowed
end

local function domain_allowed(domain, allowed)
  if domain == '' then
    return false
  end
  for _, candidate in ipairs(allowed) do
    if domain == candidate then
      return true
    end
    local suffix = '.' .. candidate
    if #domain > #suffix and string.sub(domain, -#suffix) == suffix then
      return true
    end
  end
  return false
end

rspamd_config:register_symbol({
  name = 'FROM_AUTH_DOMAIN',
  type = 'prefilter',
  -- explicit_disable keeps the symbol alive under settings that list
  -- symbols_enabled (the signing_only profile in settings.conf), which
  -- otherwise disables every symbol that is not named.
  flags = 'explicit_disable,nostat',
  priority = lua_util.symbols_priorities.top,
  description = 'Rejects a From: header outside the authenticated account domains',
  callback = function(task)
    local user = task:get_user()
    if not user or user == '' then
      reject(task, 'Authenticated user is required to authorize the From header')
      return true
    end

    if not from_auth_map then
      reject(task, 'From header authorization map is unavailable')
      return true
    end

    local raw = from_auth_map:get_key(user)
    local allowed = raw and parse_domains(raw) or {}
    if #allowed == 0 then
      reject(task, 'Account <' .. user .. '> is not authorized to send mail')
      return true
    end

    local froms = task:get_from('mime')
    if not froms or #froms == 0 then
      reject(task, 'Message has no valid From header address')
      return true
    end

    for _, from in ipairs(froms) do
      local domain = from.domain
      if type(domain) ~= 'string' then
        domain = ''
      end
      domain = string.lower(domain)
      if not domain_allowed(domain, allowed) then
        if domain == '' then
          reject(task, 'From header has no valid domain for this account')
        else
          reject(task, 'From header domain <' .. domain .. '> is not authorized for this account')
        end
        return true
      end
    end

    return false
  end,
})

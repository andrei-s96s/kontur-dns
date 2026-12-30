local function classify(dq, current)
  local blocked = false
  local listed = false
  local allowed = false
  local seen
  local seen_sources = {}
  while current do
    local sources = blocked_suffixes[current]
    listed = listed or sources ~= nil
    allowed = allowed or allowed_suffixes[current] == true
    local deadline = temporary_suffixes[current]
    if deadline and os.time() < deadline then
      dq.variable = true
      allowed = true
    end
    if sources and sources ~= true then
      for _, source in ipairs(sources) do
        if not seen_sources[source] then
          dq:addPolicyTag("dns-security:feed:" .. source)
          seen_sources[source] = true
        end
      end
    end
    local groups = category_suffixes[current]
    if groups then
      seen = seen or {}
      for _, group in ipairs(groups) do
        if not seen[group.name] then
          dq:addPolicyTag("dns-security:category:" .. group.name)
          seen[group.name] = true
        end
        blocked = blocked or group.block
      end
    end
    current = current:match("^[^.]+%.(.+)$")
  end
  return listed, blocked, allowed, seen
end

local function dga_score(name)
  local labels = {}
  for label in name:gmatch("[^.]+") do labels[#labels + 1] = label end
  if #labels < 2 then return 0 end

  local registered = labels[#labels - 1]
  local tld = labels[#labels]
  local multi_part_suffix = {co = true, com = true, net = true, org = true, gov = true, ac = true, edu = true}
  if #labels >= 3 and #tld == 2 and multi_part_suffix[registered] then
    registered = labels[#labels - 2]
  end
  if #registered < 9 or registered:sub(1, 4) == "xn--" then return 0 end

  local counts, letters, vowels, digits = {}, 0, 0, 0
  local run, longest_run = 0, 0
  for index = 1, #registered do
    local character = registered:sub(index, index)
    counts[character] = (counts[character] or 0) + 1
    if character:match("%a") then
      letters = letters + 1
      if character:match("[aeiouy]") then
        vowels = vowels + 1
        run = 0
      else
        run = run + 1
        if run > longest_run then longest_run = run end
      end
    else
      run = 0
      if character:match("%d") then digits = digits + 1 end
    end
  end

  local entropy = 0
  for _, count in pairs(counts) do
    local probability = count / #registered
    entropy = entropy - probability * (math.log(probability) / math.log(2))
  end
  local vowel_ratio = letters > 0 and vowels / letters or 0
  local digit_ratio = digits / #registered
  local score = 0
  if #registered >= 20 then score = score + 0.18
  elseif #registered >= 15 then score = score + 0.14
  else score = score + 0.08 end
  if entropy >= 4.0 then score = score + 0.34
  elseif entropy >= 3.6 then score = score + 0.25
  elseif entropy >= 3.2 then score = score + 0.12 end
  if letters > 0 and vowel_ratio < 0.12 then score = score + 0.22
  elseif letters > 0 and vowel_ratio < 0.20 then score = score + 0.16
  elseif letters > 0 and vowel_ratio > 0.65 then score = score + 0.12 end
  if digit_ratio >= 0.40 then score = score + 0.24
  elseif digit_ratio >= 0.20 then score = score + 0.16
  elseif digits > 0 then score = score + 0.06 end
  if longest_run >= 7 then score = score + 0.18
  elseif longest_run >= 5 then score = score + 0.12
  elseif longest_run >= 4 then score = score + 0.06 end
  return math.min(score, 0.99)
end

if #client_masks > 0 then
  function gettag(remote)
    for _, entry in ipairs(client_masks) do
      if entry.network:match(remote) then
        return entry.index, {"dns-security:client-group:" .. client_groups[entry.index].name}
      end
    end
    return 0
  end
end

local function apply_rules(dq, name, matched_categories)
  local group = client_groups[dq.tag or 0]
  for _, rule in ipairs(user_rules) do
    local matches_target = rule.kind == "any"
      or (rule.kind == "category" and matched_categories and matched_categories[rule.target])
      or (rule.kind == "domain" and (name == rule.target or name:sub(-#rule.target - 1) == "." .. rule.target))
    if matches_target and (not rule.qtype or rule.qtype == dq.qtype)
        and (not rule.profile or (group and group.profile == rule.profile)) then
      -- Even a client that does not match needs an uncached decision.
      if rule.clients then dq.variable = true end
      if not rule.clients or rule.clients:match(dq.remoteaddr) then
        dq:addPolicyTag("dns-security:rule:" .. rule.action .. ":" .. rule.name)
        if rule.action == "allow" or rule.action == "monitor" then return false end
        if rule.action == "block" then
          dq.rcode = blocked_rcode
          return true
        end
      end
    end
  end
end

local function short_name_alias(dq, name)
  if not short_name_suffix or short_name_suffix == "" or not name:match("^[a-z0-9][a-z0-9-]*$")
      or (dq.qtype ~= pdns.A and dq.qtype ~= pdns.AAAA) then
    return false
  end
  local target = name .. "." .. short_name_suffix
  if #target > 253 then
    dq.rcode = pdns.SERVFAIL
    return true
  end
  local listed, blocked, allowed, matched_categories = classify(dq, target)
  local decision = apply_rules(dq, target, matched_categories)
  if decision == true then return true end
  if blocking_enabled and decision == nil and not allowed and (listed or blocked) then
    dq:addPolicyTag(listed and "dns-security:blocklist" or "dns-security:category-block")
    dq.rcode = blocked_rcode
    return true
  end
  dq:addAnswer(pdns.CNAME, target .. ".", 60)
  dq.followupFunction = "followCNAMERecords"
  dq.rcode = pdns.NOERROR
  return true
end

function preresolve(dq)
  local name = dq.qname:toString():lower():gsub("%.$", "")
  local suffix = name
  while suffix do
    if packet_cache_exclusions[suffix] then
      dq.variable = true
      break
    end
    suffix = suffix:match("^[^.]+%.(.+)$")
  end
  if name == "blocked.lab.test" then
    dq:addPolicyTag("dns-security:block-page")
    if dq.qtype == pdns.A then
      dq:addAnswer(pdns.A, "127.0.0.1", 60)
    end
    dq.rcode = pdns.NOERROR
    return true
  end
  local listed, blocked, allowed, matched_categories = classify(dq, name)
  local answers = local_records[name]
  if answers then
    dq:addPolicyTag("dns-security:local-record")
    for _, record in ipairs(answers) do
      if record.type == dq.qtype or dq.qtype == pdns.ANY then
        dq:addAnswer(record.type, record.address, record.ttl)
      end
    end
    dq.rcode = pdns.NOERROR
    return true
  end
  local result = apply_rules(dq, name, matched_categories)
  if result == true then return true end
  if result == false then return short_name_alias(dq, name) end
  if allowed then
    dq:addPolicyTag("dns-security:allowlist")
    return short_name_alias(dq, name)
  end
  if dga_enabled then
    local score = dga_score(name)
    if score >= dga_review_threshold then
      dq:addPolicyTag("dns-security:dga-review")
      dq:addPolicyTag("dns-security:dga-score:" .. string.format("%.2f", score))
    end
    if blocking_enabled and score >= dga_block_threshold then
      dq:addPolicyTag("dns-security:dga-block")
      dq.rcode = blocked_rcode
      return true
    end
  end
  if blocking_enabled and (listed or blocked) then
    dq:addPolicyTag(listed and "dns-security:blocklist" or "dns-security:category-block")
    dq.rcode = blocked_rcode
    return true
  end
  return short_name_alias(dq, name)
end

local function trusted_rebinding_name(name)
  local suffix = name:toString():lower():gsub("%.$", "")
  while suffix do
    if rebinding_trusted_zones[suffix] then return true end
    suffix = suffix:match("^[^.]+%.(.+)$")
  end
  return false
end

function postresolve(dq)
  if rebinding_masks then
    local trusted_query = trusted_rebinding_name(dq.qname)
    for _, record in ipairs(dq:getRecords()) do
      if record.place == 1 and (record.type == pdns.A or record.type == pdns.AAAA)
          and rebinding_masks:match(record:getCA())
          and not (trusted_query and trusted_rebinding_name(record.name)) then
        dq:addPolicyTag("dns-security:rebinding-block")
        dq.rcode = pdns.REFUSED
        dq:setRecords({})
        return true
      end
    end
  end
  if not blocking_enabled then return false end
  for _, tag in ipairs(dq:getPolicyTags()) do
    if tag == "dns-security:allowlist" or tag:match("^dns%-security:rule:allow:") or tag:match("^dns%-security:rule:monitor:") then
      return false
    end
  end
  -- Inspect alias targets for domain policies before applying IP-based rules.
  for _, record in ipairs(dq:getRecords()) do
    if record.type == pdns.CNAME then
      local target = record:getContent():lower():gsub("%.$", "")
      local listed, blocked, allowed, categories = classify(dq, target)
      local decision = apply_rules(dq, target, categories)
      if decision == false or (decision == nil and allowed) then return false end
      if decision == true or listed or blocked then
        dq.variable = true
        if decision ~= true then
          dq:addPolicyTag(listed and "dns-security:blocklist" or "dns-security:category-block")
        end
        dq:addPolicyTag("dns-security:cname-block")
        dq.rcode = blocked_rcode
        dq:setRecords({})
        return true
      end
    end
  end
  if not geo_blocking_enabled then return false end
  for _, record in ipairs(dq:getRecords()) do
    if record.type == pdns.A or record.type == pdns.AAAA then
      local address = newCA(record:getContent())
      for country, ranges in pairs(geo_block_groups) do
        if ranges:match(address) then
          dq.variable = true
          dq:addPolicyTag("dns-security:geo-block")
          dq:addPolicyTag("dns-security:geo:" .. country)
          dq.rcode = blocked_rcode
          dq:setRecords({})
          return true
        end
      end
    end
  end
  return false
end

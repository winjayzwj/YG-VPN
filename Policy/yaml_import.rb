# frozen_string_literal: true
# Safe, self-contained Clash / Mihomo YAML parser for YG VPN.
# Runs with `/usr/bin/ruby --disable-gems`.
# Never echoes raw YAML, secrets, keys, passwords, UUIDs, or file paths to stdout/stderr.
require 'psych'
require 'json'
require 'digest'

module YGYAMLImport
  MAX_INPUT_BYTES = 16 * 1024 * 1024
  MAX_AST_DEPTH = 32
  MAX_EXPANDED_NODES = 250_000
  MAX_PROXIES = 500
  MAX_SUBSCRIPTION_PROXIES = 1_000
  MAX_RAW_PROXIES = 5_000
  MAX_PROXY_GROUPS = 200
  MAX_PROVIDERS = 200
  MAX_RULES = 20_000
  MAX_RAW_RULES = 100_000

  STRIPPED_TOP_LEVEL_KEYS = %w[
    port socks-port mixed-port redir-port tproxy-port
    external-controller external-controller-unix secret
    tun dns listeners profile authentication
  ].freeze

  ALLOWED_GROUP_TYPES = %w[
    select url-test fallback load-balance relay smart
  ].freeze

  GROUP_TYPE_ALIASES = {
    'select' => 'select',
    'selector' => 'select',
    'url-test' => 'url-test',
    'urltest' => 'url-test',
    'fallback' => 'fallback',
    'load-balance' => 'load-balance',
    'loadbalance' => 'load-balance',
    'relay' => 'relay',
    'smart' => 'smart'
  }.freeze

  ALLOWED_RULE_PROVIDER_BEHAVIORS = %w[domain ipcidr classical].freeze
  ALLOWED_RULE_PROVIDER_FORMATS = %w[yaml text mrs].freeze
  ALLOWED_LB_STRATEGIES = %w[consistent-hashing round-robin sticky-sessions].freeze

  ALLOWED_TAGS = [
    nil, '',
    '!str', '!int', '!float', '!bool', '!null', '!map', '!seq', '!merge',
    'tag:yaml.org,2002:str',
    'tag:yaml.org,2002:int',
    'tag:yaml.org,2002:float',
    'tag:yaml.org,2002:bool',
    'tag:yaml.org,2002:null',
    'tag:yaml.org,2002:map',
    'tag:yaml.org,2002:seq',
    'tag:yaml.org,2002:merge'
  ].freeze

  REMOTE_PROTOCOLS = %w[
    ss shadowsocks ssr shadowsocksr snell socks5 http vmess vless trojan
    hysteria hysteria2 wireguard tuic ssh mieru anytls sudoku masque
    trusttunnel shadowquic openvpn tailscale zerotier easytier gost-relay gostrelay
  ].freeze

  RESERVED_PROXY_NAMES = %w[
    YG YG-WG YG-DNS-PROXY DIRECT REJECT REJECT-DROP PASS PASS-RULE GLOBAL COMPATIBLE
  ].freeze

  BUILTIN_ACTIONS = %w[DIRECT REJECT REJECT-DROP PASS PASS-RULE].freeze

  OFFLINE_RULE_KINDS = %w[
    MATCH
    DOMAIN DOMAIN-SUFFIX DOMAIN-KEYWORD DOMAIN-WILDCARD DOMAIN-REGEX
    GEOIP GEOSITE
    IP-CIDR IP-CIDR6 IP-SUFFIX
    DST-PORT NETWORK
    PROCESS-NAME PROCESS-PATH PROCESS-NAME-WILDCARD PROCESS-PATH-WILDCARD
    PROCESS-NAME-REGEX PROCESS-PATH-REGEX
    AND OR NOT
  ].freeze

  SUBSCRIPTION_RULE_KINDS = (OFFLINE_RULE_KINDS + %w[
    RULE-SET SRC-IP-CIDR SRC-PORT IP-ASN
  ]).freeze

  COMPLEX_RULE_KINDS = %w[
    AND OR NOT PROCESS-PATH-REGEX PROCESS-NAME-REGEX DOMAIN-REGEX
  ].freeze

  STRING_COERCED_FIELDS = %w[
    password uuid short-id public-key private-key pre-shared-key
    sni servername cipher username obfs-password flow network
    client-fingerprint fingerprint path
  ].freeze

  BARE_KEY_PATTERN = /\A[A-Za-z0-9_.-]+\z/.freeze
  YAML_AMBIGUOUS_KEYS = %w[true false null yes no on off y n ~].freeze

  class Error < StandardError; end

  def self.emit(obj)
    STDOUT.puts(JSON.generate(obj))
    STDOUT.flush
  end

  def self.read_input(path)
    if path == '-'
      chunks = +''
      total = 0
      while (buf = STDIN.read(65_536))
        total += buf.bytesize
        raise Error, 'file_too_large' if total > MAX_INPUT_BYTES
        chunks << buf
      end
      return chunks
    end

    begin
      stat = File.stat(path)
    rescue Errno::ENOENT
      raise Error, 'file_not_found'
    rescue SystemCallError
      raise Error, 'read_failed'
    end

    raise Error, 'read_failed' unless stat.file?
    raise Error, 'file_too_large' if stat.size > MAX_INPUT_BYTES

    raw = File.open(path, 'rb') { |f| f.read(MAX_INPUT_BYTES + 1) }
    raw = +'' if raw.nil?
    raise Error, 'file_too_large' if raw.bytesize > MAX_INPUT_BYTES
    raw
  rescue Error
    raise
  rescue SystemCallError
    raise Error, 'read_failed'
  end

  def self.prepare_text(raw)
    raise Error, 'invalid_yaml' if raw.include?("\x00".b)
    text = raw.dup.force_encoding(Encoding::UTF_8)
    raise Error, 'invalid_encoding' unless text.valid_encoding?
    text = text.sub(/\A\uFEFF/, '')
    raise Error, 'empty_content' if text.strip.empty?
    text
  end

  def self.collect_and_validate_ast(node, anchors, depth)
    raise Error, 'yaml_too_complex' if depth > MAX_AST_DEPTH
    return unless node

    if node.respond_to?(:tag) && !ALLOWED_TAGS.include?(node.tag)
      raise Error, 'unsafe_yaml_tag'
    end

    if !node.is_a?(Psych::Nodes::Alias) && node.respond_to?(:anchor) && node.anchor
      anchors[node.anchor] = node
    end

    if node.respond_to?(:children) && node.children
      node.children.each do |child|
        collect_and_validate_ast(child, anchors, depth + 1)
      end
    end
  end

  def self.count_expanded_nodes(node, anchors, depth, active_anchors, state)
    raise Error, 'yaml_too_complex' if depth > MAX_AST_DEPTH
    state[:count] += 1
    raise Error, 'yaml_too_complex' if state[:count] > MAX_EXPANDED_NODES
    return unless node

    case node
    when Psych::Nodes::Alias
      target = anchors[node.anchor]
      raise Error, 'invalid_yaml' unless target
      raise Error, 'invalid_yaml' if active_anchors.include?(node.anchor)
      active_anchors.push(node.anchor)
      begin
        count_expanded_nodes(target, anchors, depth + 1, active_anchors, state)
      ensure
        active_anchors.pop
      end
    when Psych::Nodes::Mapping, Psych::Nodes::Sequence
      pushed_anchor = false
      if node.respond_to?(:anchor) && node.anchor && !active_anchors.include?(node.anchor)
        active_anchors.push(node.anchor)
        pushed_anchor = true
      end
      begin
        Array(node.children).each do |child|
          count_expanded_nodes(child, anchors, depth + 1, active_anchors, state)
        end
      ensure
        active_anchors.pop if pushed_anchor
      end
    end
  end

  def self.safe_parse_yaml(text)
    begin
      stream = Psych.parse_stream(text)
    rescue Psych::Exception
      raise Error, 'invalid_yaml'
    end

    docs = stream.children
    raise Error, 'empty_content' if docs.empty?
    raise Error, 'invalid_yaml' if docs.size > 1

    root = docs.first.root
    if root.nil? || (root.is_a?(Psych::Nodes::Scalar) && root.value.to_s.strip.empty?)
      raise Error, 'empty_content'
    end
    raise Error, 'invalid_yaml' unless root.is_a?(Psych::Nodes::Mapping)

    anchors = {}
    collect_and_validate_ast(root, anchors, 0)
    count_expanded_nodes(root, anchors, 0, [], { count: 0 })

    begin
      doc = Psych.safe_load(text, permitted_classes: [], permitted_symbols: [], aliases: true)
    rescue Psych::DisallowedClass
      raise Error, 'unsafe_yaml_tag'
    rescue Psych::Exception
      raise Error, 'invalid_yaml'
    end

    raise Error, 'empty_content' if doc.nil?
    raise Error, 'invalid_yaml' unless doc.is_a?(Hash)
    doc
  end

  def self.clean_control_chars(str)
    str.gsub(/[\x00-\x1F\x7F\u0085\u2028\u2029]/, '')
  end

  def self.scalar_to_name(val)
    return nil unless val.is_a?(String) || val.is_a?(Integer) || val.is_a?(Float)
    cleaned = clean_control_chars(val.to_s).strip
    cleaned.empty? ? nil : cleaned
  end

  def self.parse_port(val)
    port = case val
           when Integer
             val
           when String
             s = val.strip
             return nil unless s.match?(/\A\d{1,5}\z/)
             s.to_i
           else
             return nil
           end
    port.between?(1, 65_535) ? port : nil
  end

  def self.sanitize_proxy_name(display_name, used_names, node_counter)
    # Strip quotes/backslashes so YGNodePackage.validateExtraProxiesYAML simple
    # outer-quote stripping always matches the parsed Mihomo proxy name verbatim.
    base = clean_control_chars(display_name).gsub(/["\\]/, '').strip
    reserved_hit = base.empty? || RESERVED_PROXY_NAMES.include?(base.upcase)

    if reserved_hit
      loop do
        node_counter[:n] += 1
        candidate = "YG-Node-#{node_counter[:n]}"
        key = candidate.downcase
        next if used_names[key] || RESERVED_PROXY_NAMES.include?(candidate.upcase)
        used_names[key] = true
        return candidate
      end
    end

    key = base.downcase
    unless used_names[key]
      used_names[key] = true
      return base
    end

    suffix = 2
    loop do
      candidate = "#{base}-#{suffix}"
      ckey = candidate.downcase
      unless used_names[ckey] || RESERVED_PROXY_NAMES.include?(candidate.upcase)
        used_names[ckey] = true
        return candidate
      end
      suffix += 1
    end
  end

  def self.sanitize_yaml_value(val, field_key = nil, depth = 0)
    raise Error, 'yaml_too_complex' if depth > MAX_AST_DEPTH

    case val
    when nil
      nil
    when String
      val.delete("\x00")
    when TrueClass, FalseClass
      val
    when Integer
      if field_key && STRING_COERCED_FIELDS.include?(field_key.downcase)
        val.to_s
      else
        val
      end
    when Float
      return nil unless val.finite?
      if field_key && STRING_COERCED_FIELDS.include?(field_key.downcase)
        val.to_s
      else
        val
      end
    when Array
      result = []
      val.each do |item|
        cleaned = sanitize_yaml_value(item, nil, depth + 1)
        result << cleaned unless cleaned.nil?
      end
      result
    when Hash
      result = {}
      val.each do |k, v|
        next unless k.is_a?(String) || k.is_a?(Integer) || k.is_a?(Float) || k.is_a?(TrueClass) || k.is_a?(FalseClass)
        key_str = clean_control_chars(k.to_s).strip
        next if key_str.empty?
        next if depth == 0 && key_str.downcase == 'interface-name'
        cleaned = sanitize_yaml_value(v, key_str, depth + 1)
        next if cleaned.nil?
        result[key_str] = cleaned
      end
      result
    else
      nil
    end
  end

  def self.yaml_quote_string(str)
    s = str.to_s.delete("\x00")
    JSON.generate(s)
        .gsub("\u0085", '\\u0085')
        .gsub("\u2028", '\\u2028')
        .gsub("\u2029", '\\u2029')
  end

  def self.yaml_format_key(key)
    if key.match?(BARE_KEY_PATTERN) && !YAML_AMBIGUOUS_KEYS.include?(key.downcase)
      key
    else
      yaml_quote_string(key)
    end
  end

  def self.yaml_format_scalar(val)
    case val
    when String then yaml_quote_string(val)
    when TrueClass then 'true'
    when FalseClass then 'false'
    when Integer, Float then val.to_s
    else 'null'
    end
  end

  def self.serialize_kv(lines, key, val, indent)
    pad = ' ' * indent
    k = yaml_format_key(key)
    case val
    when Hash
      if val.empty?
        lines << "#{pad}#{k}: {}"
      else
        lines << "#{pad}#{k}:"
        val.keys.sort.each do |sub_k|
          serialize_kv(lines, sub_k, val[sub_k], indent + 2)
        end
      end
    when Array
      if val.empty?
        lines << "#{pad}#{k}: []"
      else
        lines << "#{pad}#{k}:"
        serialize_array_items(lines, val, indent + 2)
      end
    else
      lines << "#{pad}#{k}: #{yaml_format_scalar(val)}"
    end
  end

  def self.serialize_array_items(lines, arr, indent)
    pad = ' ' * indent
    arr.each do |item|
      case item
      when Hash
        if item.empty?
          lines << "#{pad}- {}"
        else
          sorted_keys = item.keys.sort
          first_k = sorted_keys.first
          first_v = item[first_k]
          fk = yaml_format_key(first_k)
          if first_v.is_a?(Hash) && !first_v.empty?
            lines << "#{pad}- #{fk}:"
            first_v.keys.sort.each { |sub_k| serialize_kv(lines, sub_k, first_v[sub_k], indent + 4) }
          elsif first_v.is_a?(Array) && !first_v.empty?
            lines << "#{pad}- #{fk}:"
            serialize_array_items(lines, first_v, indent + 4)
          elsif first_v.is_a?(Hash)
            lines << "#{pad}- #{fk}: {}"
          elsif first_v.is_a?(Array)
            lines << "#{pad}- #{fk}: []"
          else
            lines << "#{pad}- #{fk}: #{yaml_format_scalar(first_v)}"
          end
          sorted_keys.drop(1).each do |sub_k|
            serialize_kv(lines, sub_k, item[sub_k], indent + 2)
          end
        end
      when Array
        if item.empty?
          lines << "#{pad}- []"
        else
          lines << "#{pad}-"
          serialize_array_items(lines, item, indent + 2)
        end
      else
        lines << "#{pad}- #{yaml_format_scalar(item)}"
      end
    end
  end

  def self.serialize_proxy_yaml(proxy_name, cleaned_hash)
    lines = ["  - name: #{yaml_quote_string(proxy_name)}"]
    priority_keys = %w[type server port]
    priority_keys.each do |k|
      serialize_kv(lines, k, cleaned_hash[k], 4) if cleaned_hash.key?(k)
    end
    other_keys = (cleaned_hash.keys - (%w[name] + priority_keys)).sort
    other_keys.each do |k|
      serialize_kv(lines, k, cleaned_hash[k], 4)
    end
    lines.join("\n")
  end

  def self.parse_proxies(doc, max_proxies: MAX_PROXIES, name_map: nil)
    raw_proxies = doc['proxies']
    return [[], 0, {}, {}, {}] unless raw_proxies.is_a?(Array)
    raise Error, 'yaml_too_complex' if raw_proxies.size > MAX_RAW_PROXIES

    collected = []
    skipped = 0
    used_proxy_names = {}
    node_counter = { n: 0 }
    remote_names = {}
    direct_names = {}
    reject_names = {}
    local_name_map = {}

    raw_proxies.each do |entry|
      unless entry.is_a?(Hash)
        skipped += 1
        next
      end

      raw_name = entry['name']
      display_name = scalar_to_name(raw_name)
      raw_type = entry['type'].is_a?(String) ? clean_control_chars(entry['type']).strip.downcase : nil

      if display_name && raw_type == 'direct'
        direct_names[display_name] = true
        direct_names[raw_name.to_s.strip] = true
        skipped += 1
        next
      elsif display_name && raw_type == 'reject'
        reject_names[display_name] = true
        reject_names[raw_name.to_s.strip] = true
        skipped += 1
        next
      end

      if display_name.nil? || raw_type.nil? || !REMOTE_PROTOCOLS.include?(raw_type)
        skipped += 1
        next
      end

      # Track valid remote proxy name for rule resolution even if count cap reached.
      remote_names[display_name] = true
      remote_names[raw_name.to_s.strip] = true

      raw_server = entry['server']
      server = raw_server.is_a?(String) ? clean_control_chars(raw_server).strip : nil
      port = parse_port(entry['port'])

      if server.nil? || server.empty? || server.match?(/\s/) || port.nil?
        skipped += 1
        next
      end

      if collected.size >= max_proxies
        skipped += 1
        next
      end

      cleaned = sanitize_yaml_value(entry, nil, 0)
      unless cleaned.is_a?(Hash)
        skipped += 1
        next
      end

      proxy_name = sanitize_proxy_name(display_name, used_proxy_names, node_counter)
      raw_trimmed = raw_name.to_s.strip
      local_name_map[display_name] ||= proxy_name
      local_name_map[raw_trimmed] ||= proxy_name unless raw_trimmed.empty?
      if name_map
        name_map[display_name] ||= proxy_name
        name_map[raw_trimmed] ||= proxy_name unless raw_trimmed.empty?
      end
      cleaned['name'] = proxy_name
      cleaned['type'] = raw_type
      cleaned['server'] = server
      cleaned['port'] = port

      collected << [display_name, proxy_name, raw_type, server, port, cleaned]
    end

    proxies = collected.map do |display_name, proxy_name, raw_type, server, port, cleaned|
      if cleaned.key?('dialer-proxy')
        dp = scalar_to_name(cleaned['dialer-proxy'])
        if dp
          if direct_names[dp]
            cleaned['dialer-proxy'] = 'DIRECT'
          elsif reject_names[dp]
            cleaned['dialer-proxy'] = 'REJECT'
          elsif local_name_map[dp]
            cleaned['dialer-proxy'] = local_name_map[dp]
          end
        end
      end

      proxy_yaml = serialize_proxy_yaml(proxy_name, cleaned)
      {
        'name' => display_name,
        'proxyName' => proxy_name,
        'type' => raw_type,
        'server' => server,
        'port' => port,
        'proxyYAML' => proxy_yaml
      }
    end

    [proxies, skipped, remote_names, direct_names, reject_names]
  end

  class TargetResolver
    def initialize(doc, remote_names, direct_names, reject_names)
      @remote_names = remote_names
      @direct_names = direct_names
      @reject_names = reject_names
      @groups = {}
      raw_groups = doc['proxy-groups']
      if raw_groups.is_a?(Array)
        raw_groups.each do |g|
          next unless g.is_a?(Hash)
          gname = YGYAMLImport.scalar_to_name(g['name'])
          next unless gname
          @groups[gname] = g
          raw_str = g['name'].to_s.strip
          @groups[raw_str] = g unless raw_str.empty?
        end
      end
      @memo = {}
    end

    def resolve(raw_name, seen = [])
      name = raw_name.to_s.strip
      return nil if name.empty?

      upper = name.upcase
      return upper if BUILTIN_ACTIONS.include?(upper)
      return @memo[name] if seen.empty? && @memo.key?(name)
      return nil if seen.include?(name)

      return 'YG' if @remote_names[name]
      return 'DIRECT' if @direct_names[name]
      return 'REJECT' if @reject_names[name]

      group = @groups[name]
      if group
        action = resolve_group(name, group, seen + [name])
        @memo[name] = action if seen.empty? && !action.nil?
        return action
      end

      # Target is not built-in, not in proxies, and not in proxy-groups.
      return 'DIRECT' if upper == 'COMPATIBLE'
      'YG'
    end

    private

    def truthy?(val)
      val == true || (val.is_a?(String) && val.strip.downcase == 'true')
    end

    def has_dynamic_members?(group)
      truthy?(group['include-all']) ||
        truthy?(group['include-all-proxies']) ||
        truthy?(group['include-all-providers']) ||
        (group['use'].is_a?(Array) && !group['use'].empty?)
    end

    def resolve_group(_name, group, trail)
      gtype = group['type'].to_s.strip.downcase
      members = group['proxies'].is_a?(Array) ? group['proxies'] : []
      dynamic = has_dynamic_members?(group)

      case gtype
      when 'select', 'selector'
        members.each do |member|
          next unless member.is_a?(String) || member.is_a?(Integer) || member.is_a?(Float)
          resolved = resolve(member.to_s, trail)
          return resolved if resolved
        end
        dynamic ? 'YG' : nil
      when 'url-test', 'urltest', 'fallback', 'load-balance', 'loadbalance', 'smart', 'relay'
        return 'YG' if dynamic
        resolved = []
        members.each do |member|
          next unless member.is_a?(String) || member.is_a?(Integer) || member.is_a?(Float)
          r = resolve(member.to_s, trail)
          resolved << r if r
        end
        return nil if resolved.empty?
        return 'YG' if resolved.include?('YG')
        uniq = resolved.uniq
        uniq.size == 1 ? uniq.first : 'YG'
      else
        return 'YG' if dynamic
        members.each do |member|
          next unless member.is_a?(String) || member.is_a?(Integer) || member.is_a?(Float)
          resolved = resolve(member.to_s, trail)
          return resolved if resolved
        end
        nil
      end
    end
  end

  def self.parse_rules(doc, remote_names, direct_names, reject_names)
    raw_rules = doc['rules']
    return nil unless raw_rules.is_a?(Array) && !raw_rules.empty?
    raise Error, 'yaml_too_complex' if raw_rules.size > MAX_RAW_RULES

    resolver = TargetResolver.new(doc, remote_names, direct_names, reject_names)
    entries = []
    direct_count = 0
    proxy_count = 0
    reject_count = 0
    skipped_count = 0
    skipped_rule_set_count = 0

    raw_rules.each do |line|
      unless line.is_a?(String)
        skipped_count += 1
        next
      end
      if line.match?(/[\x00-\x1F\x7F]/) || line.include?('://')
        skipped_count += 1
        next
      end

      parts = line.split(',', -1).map(&:strip)
      kind = parts.first.to_s.upcase
      kind = 'MATCH' if kind == 'FINAL'

      if kind == 'RULE-SET'
        skipped_rule_set_count += 1
        skipped_count += 1
        next
      end

      unless OFFLINE_RULE_KINDS.include?(kind)
        skipped_count += 1
        next
      end

      if %w[AND OR NOT].include?(kind)
        upper_line = line.upcase
        if upper_line.include?('RULE-SET') ||
           upper_line.include?('IP-ASN') ||
           upper_line.match?(/(?:\A|\()\s*(?:SRC-[A-Z-]+|IN-[A-Z-]+|SUB-RULE|UID|DSCP),/) ||
           upper_line.match?(/,\s*SRC\s*(?:,|\)|$)/)
          skipped_count += 1
          next
        end
      end

      condition = nil
      raw_action = nil

      if kind == 'MATCH'
        if parts.size == 2 && !parts[1].empty?
          condition = ''
          raw_action = parts[1]
        elsif parts.size == 3 && parts[1].empty? && !parts[2].empty?
          condition = ''
          raw_action = parts[2]
        else
          skipped_count += 1
          next
        end
      elsif COMPLEX_RULE_KINDS.include?(kind)
        if parts.size < 3
          skipped_count += 1
          next
        end
        raw_action = parts.last
        condition = parts[1..-2].join(',').strip
        if condition.empty? || raw_action.empty?
          skipped_count += 1
          next
        end
      else
        if parts.size < 3
          skipped_count += 1
          next
        end
        base = parts[1]
        raw_action = parts[2]
        opts = parts.drop(3).reject(&:empty?)
        lower_opts = opts.map(&:downcase)
        if base.empty? || raw_action.empty? || !(lower_opts - %w[no-resolve]).empty?
          skipped_count += 1
          next
        end
        condition = lower_opts.empty? ? base : ([base] + lower_opts).join(',')
      end

      action = resolver.resolve(raw_action)
      unless action && (action == 'YG' || BUILTIN_ACTIONS.include?(action))
        skipped_count += 1
        next
      end

      if entries.size >= MAX_RULES
        skipped_count += 1
        next
      end

      entries << {
        'kind' => kind,
        'condition' => condition,
        'action' => action
      }
      case action
      when 'DIRECT' then direct_count += 1
      when 'YG' then proxy_count += 1
      when 'REJECT', 'REJECT-DROP' then reject_count += 1
      end
    end

    return nil if entries.empty? && skipped_count == 0

    {
      'entries' => entries,
      'directCount' => direct_count,
      'proxyCount' => proxy_count,
      'rejectCount' => reject_count,
      'skippedCount' => skipped_count,
      'skippedRuleSetCount' => skipped_rule_set_count
    }
  end

  def self.truthy_value?(val)
    val == true || (val.is_a?(String) && val.strip.downcase == 'true')
  end

  def self.optional_bool(val)
    return true if val == true
    return false if val == false
    if val.is_a?(String)
      s = val.strip.downcase
      return true if s == 'true'
      return false if s == 'false'
    end
    nil
  end

  def self.optional_int(val, min:, max:)
    num = case val
          when Integer
            val
          when String
            s = val.strip
            return nil unless s.match?(/\A\d+\z/)
            s.to_i
          else
            return nil
          end
    return min if num < min
    return max if num > max
    num
  end

  def self.sanitize_url(val, https_only: false)
    return nil unless val.is_a?(String)
    s = clean_control_chars(val).strip
    return nil if s.empty? || s.match?(/\s/)
    if https_only
      return nil unless s.match?(/\Ahttps:\/\/[^\s\/]+/i)
    else
      return nil unless s.match?(/\Ahttps?:\/\/[^\s\/]+/i)
    end
    s
  end

  def self.safe_provider_filename(name, url, index, ext)
    slug = name.gsub(/[^A-Za-z0-9_-]/, '_').gsub(/_+/, '_').sub(/\A_+/, '').sub(/_+\z/, '')
    slug = 'provider' if slug.empty?
    slug = slug[0, 32]
    url_hash = Digest::SHA256.hexdigest(url.to_s)[0, 12]
    "#{slug}_#{url_hash}_#{index}.#{ext}"
  end

  def self.safe_compile_filter_regex(pattern)
    return nil unless pattern.is_a?(String)
    s = pattern.strip
    return nil if s.empty? || s.length > 256
    # Guard against obvious catastrophic nested quantifiers on Ruby's backtracking engine.
    return nil if s.match?(/\([^)]*[+*][^)]*\)[+*{]/)
    Regexp.new(s)
  rescue RegexpError
    nil
  end

  def self.sanitize_group_name(display_name, used_names, group_counter)
    base = clean_control_chars(display_name).gsub(/["\\]/, '').strip
    reserved_hit = base.empty? ||
                   BUILTIN_ACTIONS.include?(base.upcase) ||
                   base.upcase == 'GLOBAL' ||
                   base.upcase == 'COMPATIBLE' ||
                   base.upcase == 'YG-DNS-PROXY'

    if reserved_hit
      loop do
        group_counter[:n] += 1
        candidate = "Group-#{group_counter[:n]}"
        key = candidate.downcase
        next if used_names[key]
        used_names[key] = true
        return candidate
      end
    end

    key = base.downcase
    unless used_names[key]
      used_names[key] = true
      return base
    end

    suffix = 2
    loop do
      candidate = "#{base}-#{suffix}"
      ckey = candidate.downcase
      unless used_names[ckey]
        used_names[ckey] = true
        return candidate
      end
      suffix += 1
    end
  end

  def self.parse_proxy_providers(doc)
    raw = doc['proxy-providers']
    return [{}, nil] unless raw.is_a?(Hash) && !raw.empty?

    valid_names = {}
    lines = []
    idx = 0

    raw.each do |raw_key, entry|
      break if valid_names.size >= MAX_PROVIDERS
      next unless entry.is_a?(Hash)
      name = scalar_to_name(raw_key)
      next if name.nil? || name.include?('/') || name.include?('\\') || name.include?('..')

      ptype = entry['type'].is_a?(String) ? clean_control_chars(entry['type']).strip.downcase : nil
      next unless ptype == 'http'
      url = sanitize_url(entry['url'], https_only: true)
      next if url.nil?

      idx += 1
      safe_path = "./proxy-providers/#{safe_provider_filename(name, url, idx, 'yaml')}"
      cleaned = {
        'type' => 'http',
        'url' => url,
        'path' => safe_path
      }
      interval = optional_int(entry['interval'], min: 60, max: 604_800)
      cleaned['interval'] = interval if interval

      if entry['health-check'].is_a?(Hash)
        hc = entry['health-check']
        hc_clean = {}
        hc_enable = optional_bool(hc['enable'])
        hc_clean['enable'] = hc_enable unless hc_enable.nil?
        hc_url = sanitize_url(hc['url'], https_only: false)
        hc_clean['url'] = hc_url if hc_url
        hc_interval = optional_int(hc['interval'], min: 10, max: 86_400)
        hc_clean['interval'] = hc_interval if hc_interval
        hc_lazy = optional_bool(hc['lazy'])
        hc_clean['lazy'] = hc_lazy unless hc_lazy.nil?
        cleaned['health-check'] = hc_clean unless hc_clean.empty?
      end

      valid_names[name] = true
      serialize_kv(lines, name, cleaned, 2)
    end

    [valid_names, lines.empty? ? nil : lines.join("\n")]
  end

  def self.parse_rule_providers(doc)
    raw = doc['rule-providers']
    return [{}, nil] unless raw.is_a?(Hash) && !raw.empty?

    valid_names = {}
    lines = []
    idx = 0

    raw.each do |raw_key, entry|
      break if valid_names.size >= MAX_PROVIDERS
      next unless entry.is_a?(Hash)
      name = scalar_to_name(raw_key)
      next if name.nil? || name.include?('/') || name.include?('\\') || name.include?('..')

      ptype = entry['type'].is_a?(String) ? clean_control_chars(entry['type']).strip.downcase : nil
      next unless ptype == 'http'
      url = sanitize_url(entry['url'], https_only: true)
      next if url.nil?

      behavior = entry['behavior'].is_a?(String) ? clean_control_chars(entry['behavior']).strip.downcase : 'classical'
      behavior = 'classical' unless ALLOWED_RULE_PROVIDER_BEHAVIORS.include?(behavior)

      format = entry['format'].is_a?(String) ? clean_control_chars(entry['format']).strip.downcase : nil
      format = nil unless format && ALLOWED_RULE_PROVIDER_FORMATS.include?(format)

      ext = case format
            when 'mrs' then 'mrs'
            when 'text' then 'txt'
            else 'yaml'
            end

      idx += 1
      safe_path = "./rule-providers/#{safe_provider_filename(name, url, idx, ext)}"
      cleaned = {
        'type' => 'http',
        'behavior' => behavior,
        'url' => url,
        'path' => safe_path
      }
      cleaned['format'] = format if format
      interval = optional_int(entry['interval'], min: 60, max: 604_800)
      cleaned['interval'] = interval || 86_400

      valid_names[name] = true
      serialize_kv(lines, name, cleaned, 2)
    end

    [valid_names, lines.empty? ? nil : lines.join("\n")]
  end

  def self.serialize_group_yaml(group_hash)
    lines = ["  - name: #{yaml_quote_string(group_hash['name'])}"]
    ordered_keys = %w[
      type proxies use include-all include-all-proxies include-all-providers
      filter exclude-filter exclude-type url interval tolerance lazy strategy
      disable-udp hidden icon
    ]
    ordered_keys.each do |k|
      serialize_kv(lines, k, group_hash[k], 4) if group_hash.key?(k)
    end
    lines.join("\n")
  end

  def self.parse_proxy_groups(doc, proxies, proxy_name_map, valid_proxy_providers, direct_names = {}, reject_names = {})
    raw_groups = doc['proxy-groups']
    used_names = {}
    proxies.each { |p| used_names[p['proxyName'].downcase] = true }
    group_counter = { n: 0 }

    staged = []
    group_name_map = {}

    if raw_groups.is_a?(Array)
      raw_groups.each do |entry|
        break if staged.size >= MAX_PROXY_GROUPS
        next unless entry.is_a?(Hash)

        raw_name = entry['name']
        display_name = scalar_to_name(raw_name)
        next if display_name.nil?

        raw_type = entry['type'].is_a?(String) ? clean_control_chars(entry['type']).strip.downcase : nil
        canonical_type = GROUP_TYPE_ALIASES[raw_type]
        next if canonical_type.nil?

        group_name = sanitize_group_name(display_name, used_names, group_counter)
        group_name_map[display_name] = group_name
        raw_trimmed = raw_name.to_s.strip
        group_name_map[raw_trimmed] = group_name unless raw_trimmed.empty?

        staged << [group_name, canonical_type, entry]
      end
    end

    # Auto-generate default Proxies group when proxies exist without any valid proxy-groups.
    if staged.empty? && !proxies.empty?
      default_members = proxies.map { |p| p['proxyName'] }
      default_yaml_hash = {
        'name' => 'Proxies',
        'type' => 'select',
        'proxies' => default_members
      }
      group_struct = {
        'name' => 'Proxies',
        'type' => 'select',
        'proxies' => default_members,
        'hasIncludeAll' => false
      }
      group_name_map['Proxies'] = 'Proxies'
      return [[group_struct], serialize_group_yaml(default_yaml_hash), group_name_map, true]
    end

    structured_groups = []
    yaml_blocks = []

    staged.each do |group_name, canonical_type, entry|
      members = []
      seen_members = {}
      if entry['proxies'].is_a?(Array)
        entry['proxies'].each do |m|
          m_str = scalar_to_name(m)
          next if m_str.nil?
          upper = m_str.upcase
          resolved = if BUILTIN_ACTIONS.include?(upper)
                       upper == 'PASS-RULE' ? 'PASS' : upper
                     elsif upper == 'COMPATIBLE'
                       'COMPATIBLE'
                     elsif direct_names[m_str]
                       'DIRECT'
                     elsif reject_names[m_str]
                       'REJECT'
                     elsif group_name_map[m_str]
                       group_name_map[m_str]
                     elsif proxy_name_map[m_str]
                       proxy_name_map[m_str]
                     else
                       nil
                     end
          next if resolved.nil? || resolved == group_name || seen_members[resolved]
          seen_members[resolved] = true
          members << resolved
        end
      end

      use_list = []
      if entry['use'].is_a?(Array)
        entry['use'].each do |u|
          u_str = scalar_to_name(u)
          next if u_str.nil? || !valid_proxy_providers[u_str] || use_list.include?(u_str)
          use_list << u_str
        end
      end

      include_all = optional_bool(entry['include-all'])
      include_all_proxies = optional_bool(entry['include-all-proxies'])
      include_all_providers = valid_proxy_providers.empty? ? nil : optional_bool(entry['include-all-providers'])

      filter = entry['filter'].is_a?(String) ? clean_control_chars(entry['filter']).strip : nil
      filter = nil if filter && filter.empty?
      exclude_filter = entry['exclude-filter'].is_a?(String) ? clean_control_chars(entry['exclude-filter']).strip : nil
      exclude_filter = nil if exclude_filter && exclude_filter.empty?
      exclude_type = entry['exclude-type'].is_a?(String) ? clean_control_chars(entry['exclude-type']).strip : nil
      exclude_type = nil if exclude_type && exclude_type.empty?

      url = sanitize_url(entry['url'], https_only: false)
      interval = optional_int(entry['interval'], min: 10, max: 86_400)
      tolerance = optional_int(entry['tolerance'], min: 0, max: 10_000)
      lazy = optional_bool(entry['lazy'])
      disable_udp = optional_bool(entry['disable-udp'])
      hidden = optional_bool(entry['hidden'])
      icon = sanitize_url(entry['icon'], https_only: false)

      strategy = nil
      if canonical_type == 'load-balance' && entry['strategy'].is_a?(String)
        s = clean_control_chars(entry['strategy']).strip.downcase
        strategy = s if ALLOWED_LB_STRATEGIES.include?(s)
      end

      if %w[url-test fallback load-balance smart].include?(canonical_type)
        url ||= 'http://www.gstatic.com/generate_204'
        interval ||= 300
      end

      has_include_all = (include_all == true) ||
                        (include_all_proxies == true) ||
                        (include_all_providers == true) ||
                        !use_list.empty?

      if members.empty? && !has_include_all
        if (filter || exclude_filter) && !proxies.empty?
          include_all_proxies = true
          has_include_all = true
        else
          members = ['DIRECT']
        end
      end

      yaml_hash = {
        'name' => group_name,
        'type' => canonical_type
      }
      yaml_hash['proxies'] = members unless members.empty?
      yaml_hash['use'] = use_list unless use_list.empty?
      yaml_hash['include-all'] = include_all unless include_all.nil?
      yaml_hash['include-all-proxies'] = include_all_proxies unless include_all_proxies.nil?
      yaml_hash['include-all-providers'] = include_all_providers unless include_all_providers.nil?
      yaml_hash['filter'] = filter if filter
      yaml_hash['exclude-filter'] = exclude_filter if exclude_filter
      yaml_hash['exclude-type'] = exclude_type if exclude_type
      yaml_hash['url'] = url if url
      yaml_hash['interval'] = interval if interval
      yaml_hash['tolerance'] = tolerance if tolerance
      yaml_hash['lazy'] = lazy unless lazy.nil?
      yaml_hash['strategy'] = strategy if strategy
      yaml_hash['disable-udp'] = disable_udp unless disable_udp.nil?
      yaml_hash['hidden'] = hidden unless hidden.nil?
      yaml_hash['icon'] = icon if icon

      yaml_blocks << serialize_group_yaml(yaml_hash)

      # Pre-filter static proxies for UI preview when include-all / include-all-proxies is enabled,
      # while keeping yaml_hash untouched for Mihomo's native dynamic expansion & proxy-providers.
      preview_members = members.dup
      if (include_all == true || include_all_proxies == true) && !proxies.empty?
        filter_re = filter ? safe_compile_filter_regex(filter) : nil
        exclude_re = exclude_filter ? safe_compile_filter_regex(exclude_filter) : nil
        can_prefilter = (filter.nil? || !filter_re.nil?) && (exclude_filter.nil? || !exclude_re.nil?)
        if can_prefilter
          excluded_types = {}
          if exclude_type
            exclude_type.split('|').each do |t|
              cleaned_t = t.strip.downcase
              excluded_types[cleaned_t] = true unless cleaned_t.empty?
            end
          end
          preview_seen = seen_members.dup
          proxies.each do |p|
            pname = p['proxyName']
            next if pname.nil? || pname == group_name || preview_seen[pname]
            next if excluded_types[p['type'].to_s.downcase]
            next if filter_re && !filter_re.match?(pname)
            next if exclude_re && exclude_re.match?(pname)
            preview_seen[pname] = true
            preview_members << pname
          end
        end
      end

      struct_item = {
        'name' => group_name,
        'type' => canonical_type,
        'proxies' => preview_members,
        'hasIncludeAll' => has_include_all
      }
      struct_item['icon'] = icon if icon
      struct_item['url'] = url if url
      struct_item['interval'] = interval if interval
      structured_groups << struct_item
    end

    [structured_groups, yaml_blocks.join("\n"), group_name_map, false]
  end

  def self.parse_subscription_rules(doc, group_name_map, proxy_name_map, valid_rule_providers, auto_generated_default_group, direct_names = {}, reject_names = {})
    raw_rules = doc['rules']
    return [[], 0] unless raw_rules.is_a?(Array) && !raw_rules.empty?
    raise Error, 'yaml_too_complex' if raw_rules.size > MAX_RAW_RULES

    rules = []
    skipped = 0

    raw_rules.each do |line|
      unless line.is_a?(String)
        skipped += 1
        next
      end
      if line.match?(/[\x00-\x1F\x7F]/) || line.include?('://')
        skipped += 1
        next
      end

      parts = line.split(',', -1).map(&:strip)
      kind = parts.first.to_s.upcase
      kind = 'MATCH' if kind == 'FINAL'
      unless SUBSCRIPTION_RULE_KINDS.include?(kind)
        skipped += 1
        next
      end

      formatted_rule = nil
      raw_action = nil

      if kind == 'MATCH'
        if parts.size == 2 && !parts[1].empty?
          raw_action = parts[1]
        elsif parts.size == 3 && parts[1].empty? && !parts[2].empty?
          raw_action = parts[2]
        else
          skipped += 1
          next
        end
        target = resolve_subscription_target(raw_action, group_name_map, proxy_name_map, auto_generated_default_group, direct_names, reject_names)
        if target.nil?
          skipped += 1
          next
        end
        formatted_rule = "MATCH,#{target}"
      elsif COMPLEX_RULE_KINDS.include?(kind)
        if parts.size < 3
          skipped += 1
          next
        end
        raw_action = parts.last
        condition = parts[1..-2].join(',').strip
        if condition.empty? || raw_action.empty?
          skipped += 1
          next
        end
        target = resolve_subscription_target(raw_action, group_name_map, proxy_name_map, auto_generated_default_group, direct_names, reject_names)
        if target.nil?
          skipped += 1
          next
        end
        formatted_rule = "#{kind},#{condition},#{target}"
      else
        if parts.size < 3
          skipped += 1
          next
        end
        base = parts[1]
        raw_action = parts[2]
        opts = parts.drop(3).reject(&:empty?)
        lower_opts = opts.map(&:downcase)
        if base.empty? || raw_action.empty? || !(lower_opts - %w[no-resolve src]).empty?
          skipped += 1
          next
        end
        if kind == 'RULE-SET' && !valid_rule_providers[base]
          skipped += 1
          next
        end
        target = resolve_subscription_target(raw_action, group_name_map, proxy_name_map, auto_generated_default_group, direct_names, reject_names)
        if target.nil?
          skipped += 1
          next
        end
        formatted_rule = lower_opts.empty? ? "#{kind},#{base},#{target}" : "#{kind},#{base},#{target},#{lower_opts.join(',')}"
      end

      if rules.size >= MAX_RULES
        skipped += 1
        next
      end
      rules << formatted_rule
    end

    [rules, skipped]
  end

  def self.resolve_subscription_target(raw_action, group_name_map, proxy_name_map, auto_generated_default_group, direct_names = {}, reject_names = {})
    name = clean_control_chars(raw_action.to_s).strip
    return nil if name.empty?

    upper = name.upcase
    if BUILTIN_ACTIONS.include?(upper)
      return upper == 'PASS-RULE' ? 'PASS' : upper
    end
    return 'DIRECT' if upper == 'COMPATIBLE'
    return 'DIRECT' if direct_names[name]
    return 'REJECT' if reject_names[name]
    return group_name_map[name] if group_name_map[name]
    return proxy_name_map[name] if proxy_name_map[name]
    return 'Proxies' if auto_generated_default_group && group_name_map['Proxies']
    nil
  end

  def self.run_parse_subscription(path)
    raw = read_input(path)
    text = prepare_text(raw)
    doc = safe_parse_yaml(text)

    # Explicitly strip conflicting/dangerous top-level fields before extraction.
    sanitized_doc = doc.reject { |k, _| STRIPPED_TOP_LEVEL_KEYS.include?(k.to_s.downcase) }

    proxy_name_map = {}
    proxies, skipped_proxy_count, _remote_names, direct_names, reject_names = parse_proxies(
      sanitized_doc,
      max_proxies: MAX_SUBSCRIPTION_PROXIES,
      name_map: proxy_name_map
    )
    valid_proxy_providers, proxy_providers_yaml = parse_proxy_providers(sanitized_doc)
    valid_rule_providers, rule_providers_yaml = parse_rule_providers(sanitized_doc)

    raise Error, 'empty_content' if proxies.empty? && valid_proxy_providers.empty?

    proxy_groups, proxy_groups_yaml, group_name_map, auto_default = parse_proxy_groups(
      sanitized_doc,
      proxies,
      proxy_name_map,
      valid_proxy_providers,
      direct_names,
      reject_names
    )

    raw_rules, skipped_rule_count = parse_subscription_rules(
      sanitized_doc,
      group_name_map,
      proxy_name_map,
      valid_rule_providers,
      auto_default,
      direct_names,
      reject_names
    )

    proxies_yaml = proxies.map { |p| p['proxyYAML'] }.join("\n")

    result = {
      'ok' => true,
      'proxies' => proxies,
      'proxiesYAML' => proxies_yaml,
      'skippedProxyCount' => skipped_proxy_count,
      'proxyGroups' => proxy_groups,
      'proxyGroupsYAML' => proxy_groups_yaml,
      'rawRules' => raw_rules,
      'ruleCount' => raw_rules.size,
      'skippedRuleCount' => skipped_rule_count
    }
    result['proxyProvidersYAML'] = proxy_providers_yaml if proxy_providers_yaml
    result['ruleProvidersYAML'] = rule_providers_yaml if rule_providers_yaml
    emit(result)
  end

  def self.main(argv)
    raise Error, 'invalid_arguments' unless argv.size == 2 && %w[parse parse_subscription].include?(argv[0])

    if argv[0] == 'parse_subscription'
      run_parse_subscription(argv[1])
      return
    end

    raw = read_input(argv[1])
    text = prepare_text(raw)
    doc = safe_parse_yaml(text)

    proxies, skipped_proxy_count, remote_names, direct_names, reject_names = parse_proxies(doc)
    rules = parse_rules(doc, remote_names, direct_names, reject_names)

    emit(
      'ok' => true,
      'proxies' => proxies,
      'skippedProxyCount' => skipped_proxy_count,
      'rules' => rules
    )
  end
end

if $PROGRAM_NAME == __FILE__
  begin
    YGYAMLImport.main(ARGV)
  rescue YGYAMLImport::Error => e
    YGYAMLImport.emit('ok' => false, 'code' => e.message)
    exit 1
  rescue StandardError
    YGYAMLImport.emit('ok' => false, 'code' => 'parse_failed')
    exit 1
  end
end

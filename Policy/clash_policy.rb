# frozen_string_literal: true
# Pack this single file as a resource. Only numeric status, fixed labels and
# error codes are published on stdout. Never forward parser/core diagnostics.
require 'psych'
require 'json'
require 'tmpdir'
require 'fileutils'
require 'digest'
require 'socket'
require 'securerandom'

module ClashPolicy
  ROOT = File.expand_path('~/Library/Application Support/mihomo-party')
  BINARY = '/Applications/Clash Party.app/Contents/Resources/sidecar/mihomo'
  SIGNATURE = 'anchor apple generic and identifier "mihomo" and certificate leaf[subject.OU] = "489PDK5LP3"'
  class Error < StandardError; end

  # Work on YAML syntax nodes. No object deserialization or evaluation. Ignore
  # unrelated top-level subtrees (credentials, DNS, hooks, TUN, listeners).
  def self.mapping(node)
    raise Error, 'invalid_yaml' unless node.is_a?(Psych::Nodes::Mapping)
    entries = {}
    node.children.each_slice(2) do |key, value|
      raise Error, 'ambiguous_yaml' unless key.is_a?(Psych::Nodes::Scalar) && !entries.key?(key.value)
      entries[key.value] = value
    end
    entries
  end

  def self.value(node)
    case node
    when Psych::Nodes::Scalar then node.value
    when Psych::Nodes::Sequence then node.children.map { |v| value(v) }
    when Psych::Nodes::Mapping
      fields = mapping(node)
      raise Error, 'unsupported_yaml_merge' if fields.key?('<<')
      fields.transform_values { |v| value(v) }
    else raise Error, 'unsupported_yaml_alias'
    end
  end

  def self.parse(path)
    docs = Psych.parse_stream(File.binread(path)).children
    raise Error, 'invalid_yaml' unless docs.size == 1
    mapping(docs.first.root)
  end

  def self.input_file(base, path)
    real = File.realpath(File.expand_path(path, base))
    raise Error, 'unsafe_cache' unless real.start_with?(File.realpath(base) + '/') && File.file?(real)
    real
  rescue SystemCallError
    raise Error, 'missing_local_file'
  end

  def self.config(path)
    fields = parse(path)
    raise Error, 'unsupported_yaml_merge' if fields.key?('<<')
    cfg = fields.slice('rules', 'mode', 'geodata-mode', 'ipv6', 'geodata-loader', 'geosite-matcher').transform_values { |v| value(v) }
    if fields['rule-providers']
      cfg['rule-providers'] = mapping(fields['rule-providers']).transform_values do |node|
        h = mapping(node)
        raise Error, 'unsupported_yaml_merge' if h.key?('<<')
        h.slice(*%w[type behavior format path url payload path-in-bundle]).transform_values { |v| value(v) }
      end
    end
    %w[proxies proxy-groups].each do |key|
      cfg[key] = Array(fields[key]&.children).map do |node|
        h = mapping(node)
        raise Error, 'unsupported_yaml_merge' if h.key?('<<')
        keys = key == 'proxies' ? %w[name type] : %w[name type proxies use include-all include-all-proxies include-all-providers filter exclude-filter]
        selected = h.slice(*keys).transform_values { |v| value(v) }
        # Used only to mask matching endpoints in the local rule browser.
        selected['server'] = h['server'].value if key == 'proxies' && h['server'].is_a?(Psych::Nodes::Scalar)
        selected['custom-direct'] = true if selected['type'] == 'direct' && (h.keys - %w[name type udp]).any?
        selected
      end
    end
    cfg
  end

  def self.get(socket, endpoint)
    # -q ignores curlrc. Never use an HTTP proxy, browser credentials or redirects.
    raw = IO.popen(['/usr/bin/curl', '-qfsS', '--noproxy', '*', '--max-time', '4',
                    '--max-filesize', '67108864', '--unix-socket', socket,
                    "http://localhost#{endpoint}"], err: File::NULL, &:read)
    raise Error, 'controller_read_failed' unless $?.success?
    JSON.parse(raw)
  rescue JSON::ParserError
    raise Error, 'controller_read_failed'
  end

  def self.source
    work = File.join(ROOT, 'work')
    raise Error, 'missing_effective_config' unless File.directory?(work)
    path = input_file(work, 'config.yaml')
    # Use argv only in memory. The controller can be root-owned when Party's
    # own service runs elevated. We only support its known generated workdir.
    cores = IO.popen(['/bin/ps','-axww','-o','pid=,comm='], &:read).lines.map do |line|
      pid, executable = line.strip.split(/\s+/,2)
      [pid,executable] if [BINARY,BINARY+'-alpha',BINARY+'-smart'].include?(executable)
    end.compact
    return [work, config(path), nil, nil] if cores.empty?
    raise Error, 'unsupported_active_core' unless cores.size == 1 && cores.first.last == BINARY
    command = IO.popen(['/bin/ps','-ww','-p',cores.first.first,'-o','command='], &:read).strip
    raise Error, 'ambiguous_active_core' unless command.start_with?(BINARY + ' ')
    flags = command.delete_prefix(BINARY).scan(/ ([-][\w-]+)(?: (.*?))?(?= -[\w-]+(?: |$)|$)/)
    raise Error, 'unsupported_active_arguments' if (flags.map(&:first) - %w[-d -f -ext-ctl-unix]).any?
    opts = flags.to_h
    raise Error, 'different_active_config' unless opts['-d'] == work && (!opts['-f'] || File.expand_path(opts['-f'],work) == path)
    sock = opts['-ext-ctl-unix']
    raise Error, 'active_controller_unavailable' unless sock && File.socket?(sock)
    raise Error, 'source_mode_not_rule' unless get(sock, '/configs')['mode'].to_s.downcase == 'rule'
    [work, config(path), get(sock, '/proxies').fetch('proxies'), get(sock, '/rules').fetch('rules')]
  end

  class Targets
    REMOTE = %w[ss shadowsocks ssr shadowsocksr snell socks5 http vmess vless trojan hysteria hysteria2
                wireguard tuic ssh mieru anytls sudoku masque trusttunnel shadowquic openvpn tailscale
                zerotier easytier gost-relay gostrelay].freeze
    BUILTINS = %w[DIRECT REJECT REJECT-DROP PASS PASS-RULE].freeze
    def initialize(cfg, live)
      @live = live
      @nodes = Array(cfg['proxies']).to_h { |n| [n['name'], n] }
      @groups = Array(cfg['proxy-groups']).to_h { |n| [n['name'], n] }
      @memo = {}
    end

    def resolve(name, seen = [])
      return name if BUILTINS.include?(name)
      return @memo[name] if @memo.key?(name)
      raise Error, 'cyclic_group' if seen.include?(name)
      raise Error, 'special_policy_unsupported' if %w[COMPATIBLE GLOBAL].include?(name)
      node = @live ? @live[name] : @nodes[name] || @groups[name]
      raise Error, 'unknown_policy' unless node
      type = node.fetch('type').downcase
      trail = seen + [name]
      action = if REMOTE.include?(type)
                 'YG'
               elsif %w[select selector url-test urltest fallback load-balance loadbalance].include?(type)
                 if @live && type == 'selector'
                   raise Error, 'missing_selection' unless node['now'].is_a?(String)
                   resolve(node['now'], trail)
                 else
                   # Offline selectors and dynamic balancers can collapse only
                   # when every possible leaf has the same routing semantics.
                   raise Error, 'selection_unavailable' if !@live && (node.keys - %w[name type proxies]).any?
                   members = node[@live ? 'all' : 'proxies']
                   raise Error, 'selection_unavailable' unless members.is_a?(Array) && !members.empty?
                   actions = members.map { |v| resolve(v, trail) }.uniq
                   raise Error, 'selection_unavailable' unless actions.size == 1
                   actions.first
                 end
               elsif type == 'direct' && @nodes[name] && !@nodes[name]['custom-direct']
                 'DIRECT'
               elsif type == 'reject' && name == 'REJECT'
                 'REJECT'
               else
                 raise Error, 'special_policy_unsupported'
               end
      @memo[name] = action
    end
  end

  def self.ai_rules
    packed = File.join(__dir__, 'ai-policy.json')
    file = File.file?(packed) ? packed : File.expand_path('../ProxyEngine/ai-policy.json',__dir__)
    raise Error, 'missing_ai_policy' unless File.file?(file)
    list = JSON.parse(File.binread(file))
    bundles, domains = list.values_at('bundles','domains')
    good = bundles.is_a?(Array) && !bundles.empty? && domains.is_a?(Array) && !domains.empty?
    raise Error, 'invalid_ai_policy' unless good
    bundles = bundles.map do |name|
      raise Error, 'invalid_ai_policy' unless name.is_a?(String) && name.match?(/\A[[:alnum:] ._+-]+\.app\z/i)
      # Keep spaces literal across the regex engines. Only these allowed
      # punctuation characters have regexp meaning outside a character class.
      name.gsub(/[.+]/) { |char| "\\" + char }
    end
    app = 'PROCESS-PATH-REGEX,(?i)^/(?:.*/)?(?:' + bundles.join('|') + ')/Contents/,YG'
    [app] + domains.map do |domain|
      raise Error, 'invalid_ai_policy' unless domain.is_a?(String) && domain.match?(/\A[a-z0-9-]+(?:\.[a-z0-9-]+)+\z/i)
      "DOMAIN-SUFFIX,#{domain},YG"
    end
  end
  # SOCKS5 egress is TCP CONNECT only. Do not let Mihomo skip a matched
  # non-UDP adapter and try a later DIRECT rule.
  GUARD = 'NETWORK,UDP,REJECT'
  COMPLEX = %w[AND OR NOT PROCESS-PATH-REGEX PROCESS-NAME-REGEX DOMAIN-REGEX].freeze
  def self.rule_parts(line)
    parts = line.split(',', -1).map(&:strip)
    kind = parts.first.to_s.upcase
    parts[0] = kind
    pos = if kind == 'MATCH'
            raise Error, 'invalid_rule' unless parts.size == 2
            1
          elsif COMPLEX.include?(kind)
            parts.size - 1
          else
            raise Error, 'unsupported_rule_option' unless (parts.drop(3) - %w[src no-resolve]).empty?
            2
          end
    raise Error, 'invalid_rule' unless pos >= 1 && parts[pos] && !parts[pos].empty?
    [parts, pos]
  end

  def self.rule(line, targets)
    raise Error, 'invalid_rule' unless line.is_a?(String) && !line.match?(/[\x00-\x1f]|:\/\//)
    # The front terminates inbound protocols. Fail closed for original
    # source/identity predicates whose metadata the inner SOCKS cannot preserve.
    raise Error, 'nested_process_rule' if line.match?(/\(\s*PROCESS-/i)
    raise Error, 'unsupported_rule_context' if line.match?(/(?:\A|\()\s*(?:SRC-[A-Z-]+|UID|IN-TYPE|DSCP),/i) || line.match?(/,\s*src\s*(?:,|\)|$)/)
    raise Error, 'unsupported_rule_context' if line.match?(/(?:\A|\()\s*(?:SUB-RULE|IN-NAME|IN-USER|IN-PORT|REMATCH-NAME),/i)
    parts, pos = rule_parts(line)
    original = parts[pos]
    parts[pos] = targets.resolve(original)
    [parts.join(','), original]
  end

  # Only export routing predicates and resolved actions. Never serialize the
  # source config, live controller rows, listener credentials or provider data.
  class DisplayRules
    KINDS = (COMPLEX + %w[MATCH DOMAIN DOMAIN-SUFFIX DOMAIN-KEYWORD DOMAIN-WILDCARD
      GEOIP GEOSITE IP-ASN IP-CIDR IP-CIDR6 IP-SUFFIX DST-PORT NETWORK RULE-SET
      PROCESS-NAME PROCESS-PATH PROCESS-NAME-WILDCARD PROCESS-PATH-WILDCARD]).freeze
    PRIVATE = %r{[[:cntrl:]]|://|@[^!,) ]+[:/]|[?&][^, ]+=|
                 (?:password|passwd|secret|token|api[-_]?key|private[-_]?key|authorization)\s*[=:]|
                 (?:linode|vpn-tokyo|tokyo\d+-\d+)|\.(?:internal|intranet|corp|lan|local|home\.arpa)\b|
                 [a-z0-9_+-]{40,}|[a-z0-9+/]{42,}={1,2}|\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b}ix

    def initialize(source, proxies)
      names = Array(source['proxies']).flat_map { |node| node.values_at('name','server') }
      # Group names can be ordinary service names that also occur in domain
      # predicates. The resolved action already replaces the group column.
      proxies&.each do |name, node|
        names << name if Targets::REMOTE.include?(node['type'].to_s.downcase)
      end
      source.fetch('rule-providers', {}).each_value do |provider|
        next unless provider.is_a?(Hash)
        names << provider['url'].to_s[%r{\A\w+://(?:[^/]*@)?([^/:?#]+)}, 1]
      end
      @private_names = names.compact.to_h { |s| [s.to_s.downcase, true] }
    end

    def condition(value)
      plain = value.downcase.gsub('\\', '')
      return '已隐藏' if plain.match?(PRIVATE) || @private_names.key?(plain)
      plain.scan(/[[:alnum:]_.:-]+/) do |word|
        return '已隐藏' if @private_names.key?(word)
        host = word.sub(/:\d+\z/, '').chomp('.')
        loop do
          return '已隐藏' if @private_names.key?(host)
          break unless host.include?('.')
          host = host.partition('.').last
        end
      end
      value.gsub(%r{/Users/[^/,)]+}i, '/Users/…')
    end

    def row(line, processes)
      parts, pos = ClashPolicy.rule_parts(line)
      action = parts.delete_at(pos)
      kind = parts.shift
      if kind == 'IN-USER'
        process = processes.fetch(parts.first)
        kind = process.fetch('kind')
        parts = [process.fetch('value')]
      end
      raise Error, 'unknown_policy' unless action == 'YG' || Targets::BUILTINS.include?(action)
      return {'kind'=>'OTHER', 'condition'=>'已隐藏', 'action'=>action} unless KINDS.include?(kind)
      {'kind'=>kind, 'condition'=>condition(parts.join(',')), 'action'=>action}
    end
  end

  class Plan
    attr_reader :info, :cfg, :providers, :live_rules, :work, :prefix, :provider_counts, :process_rules, :expected_live
    def initialize(work, source, proxies, live_rules, ai)
      @work, @live_rules = work, live_rules
      raise Error, 'source_mode_not_rule' unless source.fetch('mode','rule').downcase == 'rule'
      rules = source['rules']
      raise Error, 'empty_rules' unless rules.is_a?(Array) && !rules.empty?
      targets = Targets.new(source, proxies)
      @process_rules = []
      @expected_live = []
      @prefix = ([GUARD] + (ai ? ClashPolicy.ai_rules : [])).map { |s| classify(s) }
      actions = Hash.new(0)
      raise Error, 'effective_rules_changed' if live_rules && live_rules.size != rules.size
      converted = rules.each_with_index.map do |s, i|
        line, original = ClashPolicy.rule(s, targets)
        if live_rules
          live = live_rules[i]
          raise Error, 'effective_rules_changed' unless live['proxy'] == original
          raise Error, 'disabled_live_rule' if live.dig('extra','disabled')
        end
        translated = classify(line)
        if live_rules
          pair = live.values_at('type','payload')
          if translated != line
            rule = @process_rules.last
            raise Error, 'effective_rules_changed' unless pair == [rule['kind'].split('-').map(&:capitalize).join, rule['value']]
            pair = ['InUser', rule['user']]
          end
          @expected_live << pair
        end
        actions[targets.resolve(original)] += 1
        translated
      end
      @providers = source.fetch('rule-providers', {})
      @display = DisplayRules.new(source, proxies)
      @provider_counts = {}
      @geo = {}
      converted.each { |s| note_geo(s) }
      @cfg = {'mode'=>'rule', 'allow-lan'=>false, 'bind-address'=>'127.0.0.1', 'find-process-mode'=>'off',
              'tun'=>{'enable'=>false}, 'dns'=>{'enable'=>false}, 'log-level'=>'silent',
              'profile'=>{'store-selected'=>false,'store-fake-ip'=>false},
              'ipv6'=>boolean(source,'ipv6',true), 'geodata-mode'=>boolean(source,'geodata-mode',false),
              'geo-auto-update'=>false, 'geox-url'=>%w[geoip mmdb asn geosite].to_h { |k| [k, 'disabled:'] },
              'rules'=>@prefix + converted + ['MATCH,REJECT']}
      @cfg.merge!(source.slice('geodata-loader','geosite-matcher'))
      @info = {'source'=>proxies ? 'running-work-config' : 'generated-work-config',
               'ruleCount'=>rules.size, 'providerCount'=>@providers.size, 'actions'=>actions}
    end

    def snapshot
      processes = @process_rules.to_h { |rule| [rule.fetch('user'), rule] }
      @cfg.fetch('rules').slice(@prefix.size, @info.fetch('ruleCount')).map do |line|
        @display.row(line, processes)
      end
    end

    def classify(line)
      return line unless line.start_with?('PROCESS-')
      kind, rest = line.split(',',2)
      value, _, action = rest.rpartition(',')
      raise Error, 'unsupported_process_rule' unless kind.match?(/\APROCESS-(?:NAME|PATH)(?:-REGEX|-WILDCARD)?\z/) && !value.empty?
      # First process match is sufficient only for terminal actions. A PASS
      # process match could require a second matching process rule downstream.
      raise Error, 'process_fallthrough_unsupported' unless %w[YG DIRECT REJECT REJECT-DROP].include?(action)
      user = "p#{@process_rules.size}"
      @process_rules << {'kind'=>kind,'value'=>value,'user'=>user}
      "IN-USER,#{user},#{action}"
    end

    def boolean(h,key,default)
      return default unless h.key?(key)
      raise Error, 'invalid_setting' unless %w[true false].include?(h[key].to_s.downcase)
      h[key].to_s.downcase == 'true'
    end

    def note_geo(line)
      @geo[:country] = true if line.match?(/(?:\A|\()(?:SRC-)?GEOIP,(?!lan(?:,|\)|$))/i)
      @geo[:site] = true if line.match?(/(?:\A|\()GEOSITE,/i)
      @geo[:asn] = true if line.match?(/(?:\A|\()(?:SRC-)?IP-ASN,/i)
    end

    # Rebuild YAML lists as payload only. Text lists have no header/comments
    # in the derived copy. MRS uses zstd-compressed binary data.
    def entries(list, behavior)
      raise Error, 'invalid_provider' unless list.is_a?(Array) && !list.empty?
      list.each do |s|
        raise Error, 'invalid_provider' unless s.is_a?(String) && !s.empty? && !s.match?(/:\/\/|[\x00-\x1f]/)
        if behavior == 'classical'
          raise Error, 'provider_process_rule' if s.match?(/(?:\A|\()\s*PROCESS-/i)
          raise Error, 'unsupported_provider_entry' if s.match?(/(?:\A|\()\s*(?:SRC-[A-Z-]+|UID|DSCP),/i) || s.split(',').drop(2).include?('src')
        end
        valid = case behavior
                when 'domain' then s.match?(/\A[[:alnum:]._+*?-]+\z/)
                when 'ipcidr' then s.match?(/\A[0-9a-f:.]+\/\d{1,3}\z/i)
                when 'classical'
                  s.match?(/\A(?:DOMAIN(?:-SUFFIX|-KEYWORD|-REGEX|-WILDCARD)?|GEOSITE|GEOIP|IP-ASN|IP-CIDR6?|IP-SUFFIX|DST-PORT|NETWORK),[^,]/)
                end
        raise Error, 'unsupported_provider_entry' unless valid
        note_geo(s) if behavior == 'classical'
      end
      list
    end

    def provider_files(dir)
      @providers.each_with_index.to_h do |(name, h), i|
        raise Error, 'invalid_provider' unless h.is_a?(Hash) && name.is_a?(String) && !name.match?(/:\/\/|[\x00-\x1f]/)
        behavior, type = h.values_at('behavior','type')
        format = h.fetch('format','yaml')
        raise Error, 'unsupported_provider' unless %w[domain ipcidr classical].include?(behavior) && !h.key?('path-in-bundle')
        if type == 'inline'
          payload = entries(h['payload'], behavior)
          @provider_counts[name] = payload.size
          next [name, {'type'=>'inline','behavior'=>behavior,'payload'=>payload}]
        end
        raise Error, 'unsupported_provider' unless %w[file http].include?(type) && %w[yaml mrs text].include?(format)
        path = h['path']
        if path.to_s.empty? && type == 'http' && h['url'].is_a?(String)
          path = 'rules/' + Digest::MD5.hexdigest(h['url'])
        end
        raise Error, 'missing_provider_cache' if path.to_s.empty?
        input = ClashPolicy.input_file(work, path)
        file = "provider-#{i}.#{format}"
        dest = File.join(dir,file)
        case format
        when 'yaml'
          fields = ClashPolicy.parse(input)
          key = (fields.keys & %w[rules payload])
          raise Error, 'invalid_provider' unless key.size == 1
          payload = entries(ClashPolicy.value(fields.fetch(key.first)), behavior)
          format = 'text'
          File.write(dest, payload.join("\n")+"\n")
          @provider_counts[name] = payload.size
        when 'text'
          list = File.readlines(input, chomp:true).map(&:strip).reject { |s| s.empty? || s.start_with?('#','//') }
          File.write(dest,entries(list,behavior).join("\n")+"\n")
          @provider_counts[name] = list.size
        when 'mrs'
          raise Error, 'unsupported_provider' if behavior == 'classical'
          raise Error, 'invalid_mrs' unless File.binread(input,4) == "\x28\xb5\x2f\xfd".b
          FileUtils.copy_file(input, dest)
        end
        [name, {'type'=>'file','behavior'=>behavior,'format'=>format,'path'=>file}]
      end
    end

    def materialize(dir, policy_port, upstream, password)
      @cfg['rule-providers'] = provider_files(dir)
      # Preserve the installed core's lexicographic choice of MMDB when several
      # supported names coexist. Copy bounded standard assets, never link originals.
      names = Dir.children(work).sort
      kinds = []
      kinds << (@cfg['geodata-mode'] ? %w[geoip.dat] : %w[country.mmdb geoip.metadb geoip.db]) if @geo[:country]
      kinds << %w[geosite.dat] if @geo[:site]
      kinds << %w[asn.mmdb] if @geo[:asn]
      kinds.each do |choices|
        file = names.find { |n| choices.include?(n.downcase) }
        raise Error, 'missing_geodata' unless file
        FileUtils.copy_file(ClashPolicy.input_file(work,file),File.join(dir,file))
      end
      @cfg['proxies'] = [{'name'=>'YG','type'=>'socks5','server'=>'127.0.0.1','port'=>upstream,'udp'=>false}]
      users = ['other'] + @process_rules.map { |rule| rule.fetch('user') }
      @cfg['listeners'] = [{'name'=>'yg-policy', 'type'=>'socks','port'=>policy_port,'listen'=>'127.0.0.1',
                            'udp'=>false, 'users'=>users.map { |user| {'username'=>user,'password'=>password} }}]
      File.write(File.join(dir,'config.json'),JSON.generate(@cfg))
    end
  end

  def self.verify_core(path)
    ok = system('/usr/bin/codesign', '--verify', '--strict', '-R=' + SIGNATURE, path, out: File::NULL, err: File::NULL)
    raise Error, 'core_signature_invalid' unless ok
  end

  # Valid DIRECT rules need normal outbound sockets. Deny writes outside our
  # runtime, reading the original Party config, other execs, and nonlocal binds.
  SANDBOX = <<~SB
    (version 1)
    (allow default)
    (deny file-write*)
    (allow file-write* (subpath (param "RUNTIME")))
    (deny file-read* (subpath (param "PARTY")))
    (deny process-exec*)
    (allow process-exec* (literal (param "CORE")))
    (deny network-bind)
    (allow network-bind (local ip "localhost:*") (subpath (param "RUNTIME")))
  SB

  def self.core_args(dir)
    raise Error, 'elevated_launch_refused' if Process.euid.zero? || Process.euid != Process.uid
    core = File.join(dir,'mihomo')
    FileUtils.copy_file(BINARY, core)
    File.chmod(0500,core)
    verify_core(core)
    ['/usr/bin/sandbox-exec','-D',"RUNTIME=#{dir}",'-D',"CORE=#{core}",'-D',"PARTY=#{File.realpath(ROOT)}",
     '-p',SANDBOX,core,'-d',dir,'-f',File.join(dir,'config.json')]
  end

  def self.clock
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  def self.terminate(pid)
    return unless pid
    return if Process.waitpid(pid, Process::WNOHANG)
    Process.kill('TERM',pid)
    deadline = clock + 0.8
    until Process.waitpid(pid, Process::WNOHANG)
      if clock > deadline
        Process.kill('KILL',pid)
        Process.waitpid(pid)
        break
      end
      sleep 0.02
    end
  rescue Errno::ESRCH, Errno::ECHILD
    nil
  end

  def self.ports(options)
    external = {'socks'=>options.fetch('--socks-port'),'http'=>options.fetch('--http-port')}
    external['mixed'] = options['--mixed-port'] if options.key?('--mixed-port')
    external.transform_values! { |v| Integer(v,10) }
    upstream = Integer(options.fetch('--upstream-port'),10)
    numbers = external.values + [upstream]
    raise Error, 'invalid_ports' unless numbers.all? { |n| n.between?(1,65535) } && numbers.uniq.size == numbers.size
    [external, upstream]
  rescue KeyError, ArgumentError
    raise Error, 'invalid_ports'
  end

  def self.verify_runtime(plan, socket, pid, ports)
    if plan.live_rules
      rows = get(socket,'/rules').fetch('rules')
      actual = rows.slice(plan.prefix.size, plan.live_rules.size)
      raise Error, 'effective_rules_changed' unless actual && actual.size == plan.live_rules.size &&
        actual.map { |a| a.values_at('type','payload') } == plan.expected_live
    end
    unless plan.providers.empty?
      running = get(socket,'/providers/rules').fetch('providers')
      raise Error, 'invalid_provider_cache' unless running.keys.sort == plan.providers.keys.sort &&
        running.all? do |name, p|
          count = p['ruleCount']
          count.is_a?(Integer) && count.positive? && count == plan.provider_counts.fetch(name, count)
        end
    end
    owned_ports!(pid, ports)
  end

  def self.owned_ports!(pid, ports)
    # A successful connect alone could belong to another process on a busy port.
    names = IO.popen(['/usr/sbin/lsof','-nP','-a','-p',pid.to_s,'-iTCP','-sTCP:LISTEN','-Fn'],err: File::NULL,&:read)
    expected = ports.map { |n| "n127.0.0.1:#{n}" }
    raise Error, 'listen_failed' unless names.lines.map(&:strip).grep(/^n/).sort == expected.sort
  end

  def self.emit(h)
    STDOUT.puts(JSON.generate(h))
    STDOUT.flush
  end

  # The app lends fd 2 as a private, one-shot pipe. Keep diagnostics out of
  # that pipe and the existing stdout protocol. EOF delimits the snapshot.
  def self.snapshot_pipe
    return unless ENV.delete('YG_RULE_SNAPSHOT') == '1'
    return unless STDERR.stat.pipe? || STDERR.stat.socket?
    pipe = STDERR.dup.binmode
    pipe.close_on_exec = true
    STDERR.reopen(File::NULL, 'w')
    pipe
  end

  def self.publish_snapshot(plan, pipe)
    begin
      data = JSON.generate(plan.snapshot)
      offset = 0
      while offset < data.bytesize
        written = pipe.write_nonblock(data.byteslice(offset, 65536), exception: false)
        if written == :wait_writable
          # Bound an abandoned preview. A running supervisor also cancels the
          # writer on shutdown, without waiting for this timeout or a drain.
          return unless IO.select(nil, [pipe], nil, 5)
        else
          offset += written
        end
      end
    ensure
      pipe.close
    end
  rescue StandardError
    # An unavailable browser must never take down working listeners.
    nil
  end

  def self.closed_input?(delay)
    return false unless IO.select([STDIN],nil,nil,delay)
    # The contract has no stdin commands. EOF (also from a dead parent) or
    # any unsolicited input ends this instance.
    true
  end

  def self.front_path(path)
    raise Error, 'missing_policy_front' if path.to_s.empty? || !path.start_with?('/')
    real = File.realpath(path)
    stat = File.stat(real)
    raise Error, 'invalid_policy_front' unless stat.file? && File.executable?(real) && (stat.mode & 06022).zero? &&
      system('/usr/bin/codesign','--verify','--strict',real,out:File::NULL,err:File::NULL)
    real
  rescue SystemCallError
    raise Error, 'missing_policy_front'
  end

  def self.serve(plan, external, upstream, front = ENV['YG_POLICY_FRONT'], snapshot: nil)
    front = front_path(front)
    password = SecureRandom.hex(32)
    stopped = false
    %w[TERM INT HUP].each { |sig| Signal.trap(sig) { stopped = true } }
    Dir.mktmpdir('yg-policy-', '/private/tmp') do |dir|
      begin
        policy_port = TCPServer.open('127.0.0.1',0) { |s| s.addr[1] }
      end while (external.values + [upstream]).include?(policy_port)
      plan.materialize(dir,policy_port,upstream,password)
      args = core_args(dir)
      sock = File.join(dir,'api.sock')
      env = {'HOME'=>dir,'TMPDIR'=>dir,'PATH'=>'/usr/bin:/bin','LANG'=>'C'}
      return if stopped || closed_input?(0)
      pid = Process.spawn(env, *args, '-ext-ctl-unix',sock, unsetenv_others:true,
                          chdir:dir, in:File::NULL,out:File::NULL,err:File::NULL,close_others:true)
      begin
        deadline = clock + 10
        until File.socket?(sock)
          return if stopped || closed_input?(0.03)
          raise Error, 'core_start_failed' if Process.waitpid(pid,Process::WNOHANG)
          raise Error, 'core_timeout' if clock >= deadline
        end
        # Controller initialization can precede listener and provider setup.
        loop do
          return if stopped || closed_input?(0)
          raise Error, 'core_start_failed' if Process.waitpid(pid,Process::WNOHANG)
          begin
            verify_runtime(plan,sock,pid,[policy_port])
            break
          rescue Error => e
            raise unless %w[listen_failed invalid_provider_cache controller_read_failed effective_rules_changed].include?(e.message)
            raise if clock >= deadline
            return if stopped || closed_input?(0.1)
          end
        end
        # Retire the verification API and private credential file before
        # admitting clients. Both processes retain the session secret in memory.
        File.unlink(sock)
        File.unlink(File.join(dir,'config.json'))
        return if stopped || closed_input?(0)
        input, writer = IO.pipe
        reader, output = IO.pipe
        front_pid = Process.spawn(env,front,'policy-front',unsetenv_others:true,chdir:dir,
                                  in:input,out:output,err:File::NULL,close_others:true)
        input.close
        output.close
        writer.puts(JSON.generate('socksPort'=>external.fetch('socks'),'httpPort'=>external.fetch('http'),
                    'mixedPort'=>external.fetch('mixed',0),'policyPort'=>policy_port,'password'=>password,
                    'processRules'=>plan.process_rules))
        writer.flush
        deadline = clock + 10
        notice = +''
        until notice.include?("\n")
          return if stopped || closed_input?(0)
          raise Error, 'front_timeout' if clock >= deadline
          next unless IO.select([reader],nil,nil,0.05)
          chunk = reader.read_nonblock(1024,exception:false)
          raise Error, 'front_start_failed' unless chunk.is_a?(String) && notice.bytesize < 4096
          notice << chunk
        end
        raise Error, 'front_start_failed' unless JSON.parse(notice.lines.first)['event'] == 'ready'
        owned_ports!(front_pid,external.values)
        emit(plan.info.merge('event'=>'ready'))
        # A slow or closed reader cannot hold up readiness or child supervision.
        snapshot_writer = Thread.new { publish_snapshot(plan, snapshot) } if snapshot
        until stopped || closed_input?(0.1)
          raise Error, 'core_exited' if Process.waitpid(pid,Process::WNOHANG)
          raise Error, 'front_exited' if Process.waitpid(front_pid,Process::WNOHANG)
        end
      ensure
        snapshot_writer&.kill
        [writer,reader,input,output].compact.each { |pipe| pipe.close unless pipe.closed? }
        terminate(front_pid)
        terminate(pid)
      end
    end
  end

  def self.main(argv)
    File.umask(0077)
    snapshot = snapshot_pipe
    command, *pairs = argv
    raise Error, 'invalid_arguments' unless %w[discover serve].include?(command) && pairs.size.even?
    options = pairs.each_slice(2).to_h
    raise Error, 'invalid_arguments' unless (options.keys - %w[--mixed-port --socks-port --http-port --upstream-port --ai --front]).empty?
    raise Error, 'invalid_arguments' unless %w[on off].include?(options.fetch('--ai','on'))
    verify_core(BINARY)
    plan = Plan.new(*source, options.fetch('--ai','on') == 'on')
    if command == 'discover'
      emit(plan.info.merge('event'=>'discovered'))
      publish_snapshot(plan, snapshot) if snapshot
    else
      serve(plan,*ports(options),options['--front'] || ENV['YG_POLICY_FRONT'], snapshot: snapshot)
    end
  end
end

if $PROGRAM_NAME == __FILE__
  begin
    ClashPolicy.main(ARGV)
  rescue ClashPolicy::Error => e
    ClashPolicy.emit('event'=>'error','code'=>e.message)
    exit 1
  rescue StandardError
    ClashPolicy.emit('event'=>'error','code'=>'policy_input_or_runtime_error')
    exit 1
  end
end

# Run with /usr/bin/ruby test_clash_policy.rb
require 'minitest/autorun'
require_relative 'clash_policy'

class PolicyTest < Minitest::Test
  def test_selected_groups
    proxies = {'a'=>{'type'=>'Selector','now'=>'b'}, 'b'=>{'type'=>'Selector','now'=>'DIRECT'}}
    resolver = ClashPolicy::Targets.new({}, proxies)
    assert_equal 'DIRECT', resolver.resolve('a')
    proxies['b']['now'] = 'REJECT'
    assert_equal 'REJECT', ClashPolicy::Targets.new({}, proxies).resolve('a')
  end
end

class PolicyTest
  def test_remote_reject_pass_and_ambiguous_groups
    source = {'proxies'=>[{'name'=>'node','type'=>'anytls'}],
              'proxy-groups'=>[{'name'=>'pick','type'=>'select','proxies'=>%w[node DIRECT]}]}
    target = ClashPolicy::Targets.new(source,nil)
    assert_equal 'YG', target.resolve('node')
    %w[REJECT REJECT-DROP PASS PASS-RULE].each { |name| assert_equal name, target.resolve(name) }
    %w[unknown COMPATIBLE GLOBAL pick].each { |name| assert_raises(ClashPolicy::Error) { target.resolve(name) } }
    cycle = {'a'=>{'type'=>'Selector','now'=>'a'}}
    assert_raises(ClashPolicy::Error) { ClashPolicy::Targets.new({},cycle).resolve('a') }
    assert_raises(ClashPolicy::Error) { ClashPolicy.rule('SUB-RULE,(NETWORK,TCP),pick',target) }
    assert_equal 'PROCESS-PATH-REGEX,/a{1,3},YG', ClashPolicy.rule('PROCESS-PATH-REGEX,/a{1,3},node',target)[0]
    assert_equal 'IP-CIDR,10.2.0.0/16,YG,no-resolve', ClashPolicy.rule('IP-CIDR,10.2.0.0/16,node,no-resolve',target)[0]
  end

  def test_source_projection_and_assets
    Dir.mktmpdir do |work|
      url = 'https://unused.invalid/FAKE_CREDENTIAL'
      FileUtils.mkdir_p(File.join(work,'rules'))
      cached = File.join(work,'rules',Digest::MD5.hexdigest(url))
      File.write(cached, "payload:\n  - '+.cache.test'\n")
      File.write(File.join(work,'country.mmdb'),'test-country')
      File.write(File.join(work,'geoip.metadb'),'other-geo')
      File.write(File.join(work,'config.yaml'), <<~YAML)
        secret: FAKE_CONTROL
        mixed-port: 1024
        tun: {enable: true}
        proxies:
          - {name: example, type: socks5, password: FAKE_PASSWORD, server: unused.invalid}
        rule-providers:
          test-set:
            type: http
            url: "#{url}"
            header: {X-Key: FAKE_HEADER}
            behavior: domain
        rules:
          - RULE-SET,test-set,example
          - GEOIP,CN,DIRECT,no-resolve
      YAML
      cfg = ClashPolicy.config(File.join(work,'config.yaml'))
      plan = ClashPolicy::Plan.new(work,cfg,nil,nil,false)
      Dir.mktmpdir do |dest|
        plan.materialize(dest,13081,13083,'fixture-only')
        sanitized = File.read(File.join(dest,'config.json'))
        refute_match(/FAKE_|unused\.invalid|example/,sanitized)
        assert_equal "test-country",File.read(File.join(dest,'country.mmdb'))
        refute File.exist?(File.join(dest,'geoip.metadb'))
        assert_equal ['NETWORK,UDP,REJECT','RULE-SET,test-set,YG','GEOIP,CN,DIRECT,no-resolve','MATCH,REJECT'], plan.cfg['rules']
        assert_equal %w[file domain text], plan.cfg['rule-providers']['test-set'].values_at('type','behavior','format')
        File.write(File.join(work,'config.yaml'), "rules: [\"MATCH,REJECT\"]\n")
        assert_equal [
          {'kind'=>'RULE-SET','condition'=>'test-set','action'=>'YG'},
          {'kind'=>'GEOIP','condition'=>'CN,no-resolve','action'=>'DIRECT'}
        ], plan.snapshot
      end
      File.unlink(cached)
      assert_raises(ClashPolicy::Error) { Dir.mktmpdir { |d| plan.materialize(d,13081,13083,'fixture-only') } }
      File.symlink('/etc/hosts',cached)
      assert_raises(ClashPolicy::Error) { Dir.mktmpdir { |d| plan.materialize(d,13081,13083,'fixture-only') } }
    end
  end

  def test_distinct_ports_and_live_drift
    opts = {'--socks-port'=>'10001','--http-port'=>'10002','--mixed-port'=>'10003','--upstream-port'=>'10004'}
    assert_equal [{'socks'=>10001,'http'=>10002,'mixed'=>10003},10004],ClashPolicy.ports(opts)
    assert_raises(ClashPolicy::Error) { ClashPolicy.ports(opts.merge('--mixed-port'=>'10002')) }
    src = {'rules'=>['MATCH,DIRECT']}
    assert_raises(ClashPolicy::Error) { ClashPolicy::Plan.new('.',src,{},[{'proxy'=>'REJECT'}],false) }
    assert_raises(ClashPolicy::Error) { ClashPolicy::Plan.new('.',src,{},[{'proxy'=>'DIRECT','extra'=>{'disabled'=>true}}],false) }
  end
end

class PolicyTest
  def test_group_name_matching_a_public_domain_remains_searchable
    source = {'rules'=>['DOMAIN-SUFFIX,example.org,example.org','MATCH,DIRECT']}
    live = {'example.org'=>{'type'=>'Selector','now'=>'DIRECT'}}
    plan = ClashPolicy::Plan.new('.',source,live,nil,false)
    assert_equal 'example.org', plan.snapshot.first['condition']
    assert_equal 'DIRECT', plan.snapshot.first['action']
  end

  def test_snapshot_uses_effective_order_with_or_without_ai
    source = {'proxies'=>[{'name'=>'private-node','type'=>'ss'}],
              'rules'=>['DOMAIN-SUFFIX,google.com,DIRECT','PROCESS-PATH-REGEX,/a{1,3},private-node',
                        'AND,((NETWORK,TCP),(DST-PORT,443)),REJECT-DROP','MATCH,PASS-RULE']}
    on = ClashPolicy::Plan.new('.',source,nil,nil,true)
    off = ClashPolicy::Plan.new('.',source,nil,nil,false)
    ai = ClashPolicy.ai_rules
    assert_equal ['NETWORK,UDP,REJECT','IN-USER,p0,YG'] + ai.drop(1), on.prefix
    assert_equal ai.first, [on.process_rules.first['kind'],on.process_rules.first['value'],'YG'].join(',')
    assert_equal ['NETWORK,UDP,REJECT'], off.prefix
    assert_equal 'DOMAIN-SUFFIX,google.com,DIRECT', on.cfg['rules'][on.prefix.size]
    assert_equal 'IN-USER,p1,YG', on.cfg['rules'][on.prefix.size + 1]
    assert_equal [
      {'kind'=>'DOMAIN-SUFFIX','condition'=>'google.com','action'=>'DIRECT'},
      {'kind'=>'PROCESS-PATH-REGEX','condition'=>'/a{1,3}','action'=>'YG'},
      {'kind'=>'AND','condition'=>'((NETWORK,TCP),(DST-PORT,443))','action'=>'REJECT-DROP'},
      {'kind'=>'MATCH','condition'=>'','action'=>'PASS-RULE'}
    ], on.snapshot
    assert_equal on.snapshot, off.snapshot
    assert_equal source['rules'].size, on.info['ruleCount']
  end

  def test_snapshot_masks_private_conditions_and_preserves_resolved_actions
    source = {'proxies'=>[{'name'=>'private-node','type'=>'ss','server'=>'private.example'}],
              'rule-providers'=>{'list'=>{'url'=>'https://subscription.example/list?token=fake'}},
              'rules'=>['DOMAIN,private.example,pick','DOMAIN,subscription.example,DIRECT',
                        'DOMAIN-REGEX,^private\.example$,REJECT','RULE-SET,token=fake,REJECT',
                        'PROCESS-PATH,/Users/private-user/Browser,REJECT','MATCH,pick']}
    live = {'pick'=>{'type'=>'Selector','now'=>'private-node'},'private-node'=>{'type'=>'ss'}}
    plan = ClashPolicy::Plan.new('.',source,live,nil,false)
    live['pick']['now'] = 'DIRECT'
    rows = plan.snapshot
    assert_equal ['已隐藏'] * 4 + ['/Users/…/Browser',''], rows.map { |row| row['condition'] }
    assert_equal %w[YG DIRECT REJECT REJECT REJECT YG], rows.map { |row| row['action'] }
    refute_match(/private|subscription|fake|pick|IN-USER/, JSON.generate(rows))
  end

  def test_process_translation_preserves_preceding_domain_rule
    source = {'rules'=>['DOMAIN,local.invalid,DIRECT','PROCESS-PATH-REGEX,/X\.app/,REJECT',
                        'PROCESS-NAME,Browser,DIRECT','MATCH,REJECT']}
    plan = ClashPolicy::Plan.new('.',source,nil,nil,false)
    assert_equal ['NETWORK,UDP,REJECT','DOMAIN,local.invalid,DIRECT','IN-USER,p0,REJECT',
                  'IN-USER,p1,DIRECT','MATCH,REJECT','MATCH,REJECT'],plan.cfg['rules']
    assert_equal [{'kind'=>'PROCESS-PATH-REGEX','value'=>'/X\.app/','user'=>'p0'},
                  {'kind'=>'PROCESS-NAME','value'=>'Browser','user'=>'p1'}],plan.process_rules
    ['AND,((PROCESS-NAME,a),(NETWORK,TCP)),DIRECT','PROCESS-NAME,b,PASS',
     'SRC-PORT,25,DIRECT','IP-CIDR,10.0.0.0/8,DIRECT,src'].each do |line|
      assert_raises(ClashPolicy::Error) { ClashPolicy::Plan.new('.',{'rules'=>[line]},nil,nil,false) }
    end
  end
end

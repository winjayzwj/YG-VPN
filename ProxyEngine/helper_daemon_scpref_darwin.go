//go:build darwin && cgo

package main

/*
#cgo LDFLAGS: -framework SystemConfiguration -framework CoreFoundation

#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
	int enabled;
	char *server;
	int port;
} sc_proxy_endpoint_t;

typedef struct {
	char *name;
	int enabled;
	sc_proxy_endpoint_t web;
	sc_proxy_endpoint_t secure_web;
	sc_proxy_endpoint_t socks;
	int auto_proxy_enabled;
	char *auto_proxy_url;
	int auto_discovery_on;
	char **bypass_domains;
	size_t bypass_count;
} sc_proxy_service_t;

typedef struct {
	sc_proxy_service_t *items;
	size_t count;
} sc_proxy_list_t;

typedef struct {
	int set_server;
	char *server;
	int port;
	int set_enable;
	int enabled;
} sc_proxy_endpoint_patch_t;

typedef struct {
	char *service;
	int has_web;
	sc_proxy_endpoint_patch_t web;
	int has_secure_web;
	sc_proxy_endpoint_patch_t secure_web;
	int has_socks;
	sc_proxy_endpoint_patch_t socks;
	int set_auto_proxy_url;
	char *auto_proxy_url;
	int set_auto_proxy_on;
	int auto_proxy_on;
	int set_auto_discovery;
	int auto_discovery_on;
	int set_bypass_domains;
	char **bypass_domains;
	size_t bypass_count;
} sc_proxy_update_t;

static char *sc_error_dup(const char *prefix) {
	const char *sc_msg = SCErrorString(SCError());
	if (!sc_msg) {
		sc_msg = "unknown SystemConfiguration error";
	}
	size_t plen = prefix ? strlen(prefix) : 0;
	size_t mlen = strlen(sc_msg);
	char *buf = (char *)malloc(plen + 2 + mlen + 1);
	if (!buf) {
		return NULL;
	}
	if (plen > 0) {
		memcpy(buf, prefix, plen);
		buf[plen] = ':';
		buf[plen + 1] = ' ';
		memcpy(buf + plen + 2, sc_msg, mlen + 1);
	} else {
		memcpy(buf, sc_msg, mlen + 1);
	}
	return buf;
}

static char *cf_string_to_cstr(CFStringRef str) {
	if (!str || CFGetTypeID(str) != CFStringGetTypeID()) {
		return NULL;
	}
	CFIndex len = CFStringGetLength(str);
	CFIndex maxSize = CFStringGetMaximumSizeForEncoding(len, kCFStringEncodingUTF8) + 1;
	if (maxSize <= 0) {
		return NULL;
	}
	char *buf = (char *)malloc((size_t)maxSize);
	if (!buf) {
		return NULL;
	}
	if (!CFStringGetCString(str, buf, maxSize, kCFStringEncodingUTF8)) {
		free(buf);
		return NULL;
	}
	return buf;
}

static int cf_dict_get_int(CFDictionaryRef dict, CFStringRef key, int *ok) {
	if (ok) {
		*ok = 0;
	}
	if (!dict || !key) {
		return 0;
	}
	CFTypeRef val = CFDictionaryGetValue(dict, key);
	if (!val) {
		return 0;
	}
	if (CFGetTypeID(val) == CFNumberGetTypeID()) {
		int v = 0;
		if (CFNumberGetValue((CFNumberRef)val, kCFNumberIntType, &v)) {
			if (ok) {
				*ok = 1;
			}
			return v;
		}
	} else if (CFGetTypeID(val) == CFBooleanGetTypeID()) {
		if (ok) {
			*ok = 1;
		}
		return CFBooleanGetValue((CFBooleanRef)val) ? 1 : 0;
	}
	return 0;
}

static char *cf_dict_get_cstr(CFDictionaryRef dict, CFStringRef key) {
	if (!dict || !key) {
		return NULL;
	}
	CFTypeRef val = CFDictionaryGetValue(dict, key);
	if (!val || CFGetTypeID(val) != CFStringGetTypeID()) {
		return NULL;
	}
	return cf_string_to_cstr((CFStringRef)val);
}

static int cf_dict_set_int(CFMutableDictionaryRef dict, CFStringRef key, int val) {
	CFNumberRef num = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &val);
	if (!num) {
		return -1;
	}
	CFDictionarySetValue(dict, key, num);
	CFRelease(num);
	return 0;
}

static int cf_dict_set_cstr(CFMutableDictionaryRef dict, CFStringRef key, const char *val) {
	if (!val || val[0] == '\0') {
		CFDictionaryRemoveValue(dict, key);
		return 0;
	}
	CFStringRef str = CFStringCreateWithCString(kCFAllocatorDefault, val, kCFStringEncodingUTF8);
	if (!str) {
		return -1;
	}
	CFDictionarySetValue(dict, key, str);
	CFRelease(str);
	return 0;
}

static int sc_service_is_hidden(SCPreferencesRef prefs, SCNetworkServiceRef service) {
	CFStringRef sid = SCNetworkServiceGetServiceID(service);
	if (!sid) {
		return 0;
	}
	CFStringRef path = CFStringCreateWithFormat(kCFAllocatorDefault, NULL, CFSTR("/NetworkServices/%@/Interface"), sid);
	if (!path) {
		return 0;
	}
	CFDictionaryRef ifaceDict = SCPreferencesPathGetValue(prefs, path);
	int ok = 0;
	int hidden = 0;
	if (ifaceDict && CFGetTypeID(ifaceDict) == CFDictionaryGetTypeID()) {
		hidden = cf_dict_get_int(ifaceDict, CFSTR("HiddenConfiguration"), &ok);
	}
	CFRelease(path);
	return (ok && hidden != 0) ? 1 : 0;
}

static CFArrayRef sc_collect_ordered_services(SCNetworkSetRef set) {
	CFArrayRef raw = SCNetworkSetCopyServices(set);
	if (!raw) {
		return NULL;
	}
	CFIndex rawCount = CFArrayGetCount(raw);
	if (rawCount <= 0) {
		return raw;
	}
	CFMutableArrayRef ordered = CFArrayCreateMutable(kCFAllocatorDefault, rawCount, &kCFTypeArrayCallBacks);
	if (!ordered) {
		CFRelease(raw);
		return NULL;
	}
	unsigned char *used = (unsigned char *)calloc((size_t)rawCount, 1);
	if (!used) {
		CFRelease(ordered);
		CFRelease(raw);
		return NULL;
	}
	CFArrayRef order = SCNetworkSetGetServiceOrder(set);
	if (order && CFGetTypeID(order) == CFArrayGetTypeID()) {
		CFIndex orderCount = CFArrayGetCount(order);
		for (CFIndex i = 0; i < orderCount; i++) {
			CFTypeRef wantID = CFArrayGetValueAtIndex(order, i);
			if (!wantID || CFGetTypeID(wantID) != CFStringGetTypeID()) {
				continue;
			}
			for (CFIndex j = 0; j < rawCount; j++) {
				if (used[j]) {
					continue;
				}
				SCNetworkServiceRef svc = (SCNetworkServiceRef)CFArrayGetValueAtIndex(raw, j);
				CFStringRef sid = SCNetworkServiceGetServiceID(svc);
				if (sid && CFEqual(sid, wantID)) {
					used[j] = 1;
					CFArrayAppendValue(ordered, svc);
					break;
				}
			}
		}
	}
	for (CFIndex j = 0; j < rawCount; j++) {
		if (!used[j]) {
			CFArrayAppendValue(ordered, CFArrayGetValueAtIndex(raw, j));
		}
	}
	free(used);
	CFRelease(raw);
	return ordered;
}

static void sc_proxy_list_free(sc_proxy_list_t *list) {
	if (!list || !list->items) {
		return;
	}
	for (size_t i = 0; i < list->count; i++) {
		sc_proxy_service_t *s = &list->items[i];
		free(s->name);
		free(s->web.server);
		free(s->secure_web.server);
		free(s->socks.server);
		free(s->auto_proxy_url);
		for (size_t j = 0; j < s->bypass_count; j++) {
			free(s->bypass_domains[j]);
		}
		free(s->bypass_domains);
	}
	free(list->items);
	list->items = NULL;
	list->count = 0;
}

static void sc_read_endpoint(CFDictionaryRef dict, CFStringRef enableKey, CFStringRef proxyKey, CFStringRef portKey, sc_proxy_endpoint_t *out) {
	int ok = 0;
	int en = cf_dict_get_int(dict, enableKey, &ok);
	out->enabled = (ok && en != 0) ? 1 : 0;
	out->server = cf_dict_get_cstr(dict, proxyKey);
	int port = cf_dict_get_int(dict, portKey, &ok);
	out->port = (ok && port > 0 && port <= 65535) ? port : 0;
}

static int sc_pref_read_all_proxies(sc_proxy_list_t *out, char **err_out) {
	int ret = -1;
	SCPreferencesRef prefs = NULL;
	SCNetworkSetRef set = NULL;
	CFArrayRef services = NULL;

	out->items = NULL;
	out->count = 0;

	prefs = SCPreferencesCreate(kCFAllocatorDefault, CFSTR("com.winjay.personalvpn.helper"), NULL);
	if (!prefs) {
		if (err_out) *err_out = sc_error_dup("SCPreferencesCreate failed");
		goto cleanup;
	}
	set = SCNetworkSetCopyCurrent(prefs);
	if (!set) {
		if (err_out) *err_out = sc_error_dup("SCNetworkSetCopyCurrent failed");
		goto cleanup;
	}
	services = sc_collect_ordered_services(set);
	if (!services) {
		if (err_out) *err_out = sc_error_dup("SCNetworkSetCopyServices failed");
		goto cleanup;
	}

	CFIndex svcCount = CFArrayGetCount(services);
	if (svcCount > 0) {
		out->items = (sc_proxy_service_t *)calloc((size_t)svcCount, sizeof(sc_proxy_service_t));
		if (!out->items) {
			if (err_out) *err_out = strdup("out of memory");
			goto cleanup;
		}
	}

	for (CFIndex i = 0; i < svcCount; i++) {
		SCNetworkServiceRef svc = (SCNetworkServiceRef)CFArrayGetValueAtIndex(services, i);
		if (sc_service_is_hidden(prefs, svc)) {
			continue;
		}
		CFStringRef nameRef = SCNetworkServiceGetName(svc);
		if (!nameRef) {
			continue;
		}
		char *name = cf_string_to_cstr(nameRef);
		if (!name || name[0] == '\0') {
			free(name);
			continue;
		}

		sc_proxy_service_t *item = &out->items[out->count++];
		item->name = name;
		item->enabled = SCNetworkServiceGetEnabled(svc) ? 1 : 0;

		SCNetworkProtocolRef proto = SCNetworkServiceCopyProtocol(svc, kSCNetworkProtocolTypeProxies);
		if (!proto) {
			continue;
		}
		CFDictionaryRef dict = SCNetworkProtocolGetConfiguration(proto);
		if (dict && CFGetTypeID(dict) == CFDictionaryGetTypeID()) {
			sc_read_endpoint(dict, kSCPropNetProxiesHTTPEnable, kSCPropNetProxiesHTTPProxy, kSCPropNetProxiesHTTPPort, &item->web);
			sc_read_endpoint(dict, kSCPropNetProxiesHTTPSEnable, kSCPropNetProxiesHTTPSProxy, kSCPropNetProxiesHTTPSPort, &item->secure_web);
			sc_read_endpoint(dict, kSCPropNetProxiesSOCKSEnable, kSCPropNetProxiesSOCKSProxy, kSCPropNetProxiesSOCKSPort, &item->socks);

			int ok = 0;
			int autoEn = cf_dict_get_int(dict, kSCPropNetProxiesProxyAutoConfigEnable, &ok);
			item->auto_proxy_enabled = (ok && autoEn != 0) ? 1 : 0;
			item->auto_proxy_url = cf_dict_get_cstr(dict, kSCPropNetProxiesProxyAutoConfigURLString);

			int autoDisc = cf_dict_get_int(dict, kSCPropNetProxiesProxyAutoDiscoveryEnable, &ok);
			item->auto_discovery_on = (ok && autoDisc != 0) ? 1 : 0;

			CFTypeRef exVal = CFDictionaryGetValue(dict, kSCPropNetProxiesExceptionsList);
			if (exVal && CFGetTypeID(exVal) == CFArrayGetTypeID()) {
				CFArrayRef arr = (CFArrayRef)exVal;
				CFIndex n = CFArrayGetCount(arr);
				if (n > 0) {
					char **domains = (char **)calloc((size_t)n, sizeof(char *));
					if (!domains) {
						CFRelease(proto);
						if (err_out) *err_out = strdup("out of memory");
						sc_proxy_list_free(out);
						goto cleanup;
					}
					size_t dcount = 0;
					for (CFIndex j = 0; j < n; j++) {
						CFTypeRef elem = CFArrayGetValueAtIndex(arr, j);
						if (elem && CFGetTypeID(elem) == CFStringGetTypeID()) {
							char *ds = cf_string_to_cstr((CFStringRef)elem);
							if (ds) {
								domains[dcount++] = ds;
							}
						}
					}
					item->bypass_domains = domains;
					item->bypass_count = dcount;
				}
			}
		}
		CFRelease(proto);
	}
	ret = 0;

cleanup:
	if (services) CFRelease(services);
	if (set) CFRelease(set);
	if (prefs) CFRelease(prefs);
	return ret;
}

static int sc_apply_endpoint_patch(CFMutableDictionaryRef dict, const sc_proxy_endpoint_patch_t *patch, CFStringRef enableKey, CFStringRef proxyKey, CFStringRef portKey) {
	if (patch->set_server) {
		if (cf_dict_set_cstr(dict, proxyKey, patch->server) != 0) {
			return -1;
		}
		if (patch->port > 0) {
			if (cf_dict_set_int(dict, portKey, patch->port) != 0) {
				return -1;
			}
		} else {
			CFDictionaryRemoveValue(dict, portKey);
		}
	}
	if (patch->set_enable) {
		if (cf_dict_set_int(dict, enableKey, patch->enabled ? 1 : 0) != 0) {
			return -1;
		}
	}
	return 0;
}

static int sc_apply_update_to_dict(CFMutableDictionaryRef dict, const sc_proxy_update_t *upd) {
	if (upd->has_web) {
		if (sc_apply_endpoint_patch(dict, &upd->web, kSCPropNetProxiesHTTPEnable, kSCPropNetProxiesHTTPProxy, kSCPropNetProxiesHTTPPort) != 0) {
			return -1;
		}
	}
	if (upd->has_secure_web) {
		if (sc_apply_endpoint_patch(dict, &upd->secure_web, kSCPropNetProxiesHTTPSEnable, kSCPropNetProxiesHTTPSProxy, kSCPropNetProxiesHTTPSPort) != 0) {
			return -1;
		}
	}
	if (upd->has_socks) {
		if (sc_apply_endpoint_patch(dict, &upd->socks, kSCPropNetProxiesSOCKSEnable, kSCPropNetProxiesSOCKSProxy, kSCPropNetProxiesSOCKSPort) != 0) {
			return -1;
		}
	}
	if (upd->set_auto_proxy_url) {
		if (cf_dict_set_cstr(dict, kSCPropNetProxiesProxyAutoConfigURLString, upd->auto_proxy_url) != 0) {
			return -1;
		}
	}
	if (upd->set_auto_proxy_on) {
		if (cf_dict_set_int(dict, kSCPropNetProxiesProxyAutoConfigEnable, upd->auto_proxy_on ? 1 : 0) != 0) {
			return -1;
		}
	}
	if (upd->set_auto_discovery) {
		if (cf_dict_set_int(dict, kSCPropNetProxiesProxyAutoDiscoveryEnable, upd->auto_discovery_on ? 1 : 0) != 0) {
			return -1;
		}
	}
	if (upd->set_bypass_domains) {
		if (upd->bypass_count == 0) {
			CFDictionaryRemoveValue(dict, kSCPropNetProxiesExceptionsList);
		} else {
			CFMutableArrayRef arr = CFArrayCreateMutable(kCFAllocatorDefault, (CFIndex)upd->bypass_count, &kCFTypeArrayCallBacks);
			if (!arr) {
				return -1;
			}
			for (size_t i = 0; i < upd->bypass_count; i++) {
				const char *dom = upd->bypass_domains[i];
				if (!dom || dom[0] == '\0') {
					continue;
				}
				CFStringRef s = CFStringCreateWithCString(kCFAllocatorDefault, dom, kCFStringEncodingUTF8);
				if (!s) {
					CFRelease(arr);
					return -1;
				}
				CFArrayAppendValue(arr, s);
				CFRelease(s);
			}
			if (CFArrayGetCount(arr) == 0) {
				CFDictionaryRemoveValue(dict, kSCPropNetProxiesExceptionsList);
			} else {
				CFDictionarySetValue(dict, kSCPropNetProxiesExceptionsList, arr);
			}
			CFRelease(arr);
		}
	}
	return 0;
}

static int sc_pref_apply_batch(const sc_proxy_update_t *updates, size_t count, char **err_out) {
	if (count == 0) {
		return 0;
	}

	int ret = -1;
	int locked = 0;
	int modified = 0;
	SCPreferencesRef prefs = NULL;
	SCNetworkSetRef set = NULL;
	CFArrayRef services = NULL;

	prefs = SCPreferencesCreate(kCFAllocatorDefault, CFSTR("com.winjay.personalvpn.helper"), NULL);
	if (!prefs) {
		if (err_out) *err_out = sc_error_dup("SCPreferencesCreate failed");
		goto cleanup;
	}
	if (!SCPreferencesLock(prefs, TRUE)) {
		if (err_out) *err_out = sc_error_dup("SCPreferencesLock failed");
		goto cleanup;
	}
	locked = 1;
	SCPreferencesSynchronize(prefs);

	set = SCNetworkSetCopyCurrent(prefs);
	if (!set) {
		if (err_out) *err_out = sc_error_dup("SCNetworkSetCopyCurrent failed");
		goto cleanup;
	}
	services = SCNetworkSetCopyServices(set);
	if (!services) {
		if (err_out) *err_out = sc_error_dup("SCNetworkSetCopyServices failed");
		goto cleanup;
	}

	CFIndex svcCount = CFArrayGetCount(services);
	for (size_t u = 0; u < count; u++) {
		const sc_proxy_update_t *upd = &updates[u];
		if (!upd->service || upd->service[0] == '\0') {
			continue;
		}
		CFStringRef targetName = CFStringCreateWithCString(kCFAllocatorDefault, upd->service, kCFStringEncodingUTF8);
		if (!targetName) {
			if (err_out) *err_out = strdup("invalid UTF-8 service name");
			goto cleanup;
		}
		for (CFIndex i = 0; i < svcCount; i++) {
			SCNetworkServiceRef svc = (SCNetworkServiceRef)CFArrayGetValueAtIndex(services, i);
			if (sc_service_is_hidden(prefs, svc)) {
				continue;
			}
			CFStringRef svcName = SCNetworkServiceGetName(svc);
			if (!svcName || !CFEqual(svcName, targetName)) {
				continue;
			}
			SCNetworkProtocolRef proto = SCNetworkServiceCopyProtocol(svc, kSCNetworkProtocolTypeProxies);
			if (!proto) {
				if (SCNetworkServiceAddProtocolType(svc, kSCNetworkProtocolTypeProxies)) {
					proto = SCNetworkServiceCopyProtocol(svc, kSCNetworkProtocolTypeProxies);
				}
			}
			if (!proto) {
				CFRelease(targetName);
				if (err_out) *err_out = sc_error_dup("SCNetworkServiceCopyProtocol(Proxies) failed");
				goto cleanup;
			}
			CFDictionaryRef cur = SCNetworkProtocolGetConfiguration(proto);
			CFMutableDictionaryRef dict = cur
				? CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, cur)
				: CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
			if (!dict) {
				CFRelease(proto);
				CFRelease(targetName);
				if (err_out) *err_out = strdup("failed to create mutable proxies dictionary");
				goto cleanup;
			}
			if (sc_apply_update_to_dict(dict, upd) != 0) {
				CFRelease(dict);
				CFRelease(proto);
				CFRelease(targetName);
				if (err_out) *err_out = strdup("failed to apply proxy dictionary update");
				goto cleanup;
			}
			if (!SCNetworkProtocolSetConfiguration(proto, dict)) {
				CFRelease(dict);
				CFRelease(proto);
				CFRelease(targetName);
				if (err_out) *err_out = sc_error_dup("SCNetworkProtocolSetConfiguration failed");
				goto cleanup;
			}
			CFRelease(dict);
			CFRelease(proto);
			modified = 1;
		}
		CFRelease(targetName);
	}

	if (modified) {
		if (!SCPreferencesCommitChanges(prefs)) {
			if (err_out) *err_out = sc_error_dup("SCPreferencesCommitChanges failed");
			goto cleanup;
		}
		if (!SCPreferencesApplyChanges(prefs)) {
			if (err_out) *err_out = sc_error_dup("SCPreferencesApplyChanges failed");
			goto cleanup;
		}
	}
	ret = 0;

cleanup:
	if (services) CFRelease(services);
	if (set) CFRelease(set);
	if (locked) SCPreferencesUnlock(prefs);
	if (prefs) CFRelease(prefs);
	return ret;
}
*/
import "C"

import (
	"errors"
	"strings"
	"unsafe"
)

func scPrefNormalizeCString(s *C.char) string {
	if s == nil {
		return ""
	}
	val := strings.TrimSpace(C.GoString(s))
	if val == "" || strings.EqualFold(val, "(null)") {
		return ""
	}
	return val
}

func scPrefEndpointFromC(ep C.sc_proxy_endpoint_t) macProxyEndpoint {
	port := int(ep.port)
	if port < 1 || port > 65535 {
		port = 0
	}
	return macProxyEndpoint{
		Enabled: ep.enabled != 0,
		Server:  scPrefNormalizeCString(ep.server),
		Port:    port,
	}
}

func scPrefReadAllProxies() ([]scPrefServiceSnapshot, error) {
	var list C.sc_proxy_list_t
	var cErr *C.char
	rc := C.sc_pref_read_all_proxies(&list, &cErr)
	defer C.sc_proxy_list_free(&list)
	if cErr != nil {
		defer C.free(unsafe.Pointer(cErr))
	}
	if rc != 0 {
		if cErr != nil {
			return nil, errors.New(C.GoString(cErr))
		}
		return nil, errors.New("SCPreferences read failed")
	}
	if list.count == 0 || list.items == nil {
		return nil, nil
	}

	cItems := unsafe.Slice(list.items, int(list.count))
	res := make([]scPrefServiceSnapshot, 0, len(cItems))
	for _, cItem := range cItems {
		name := scPrefNormalizeCString(cItem.name)
		if name == "" {
			continue
		}
		var bypass []string
		if cItem.bypass_count > 0 && cItem.bypass_domains != nil {
			cDoms := unsafe.Slice(cItem.bypass_domains, int(cItem.bypass_count))
			bypass = make([]string, 0, len(cDoms))
			for _, cd := range cDoms {
				if d := scPrefNormalizeCString(cd); d != "" {
					bypass = append(bypass, d)
				}
			}
			if len(bypass) == 0 {
				bypass = nil
			}
		}
		res = append(res, scPrefServiceSnapshot{
			Name:    name,
			Enabled: cItem.enabled != 0,
			State: macServiceProxyState{
				Web:              scPrefEndpointFromC(cItem.web),
				SecureWeb:        scPrefEndpointFromC(cItem.secure_web),
				SOCKS:            scPrefEndpointFromC(cItem.socks),
				AutoProxyEnabled: cItem.auto_proxy_enabled != 0,
				AutoProxyURL:     scPrefNormalizeCString(cItem.auto_proxy_url),
				AutoDiscoveryOn:  cItem.auto_discovery_on != 0,
				BypassDomains:    bypass,
			},
		})
	}
	return res, nil
}

func scPrefApplyBatch(updates []scPrefServiceUpdate) error {
	if len(updates) == 0 {
		return nil
	}

	var allocs []unsafe.Pointer
	defer func() {
		for _, ptr := range allocs {
			C.free(ptr)
		}
	}()
	allocCStr := func(s string) *C.char {
		cs := C.CString(s)
		allocs = append(allocs, unsafe.Pointer(cs))
		return cs
	}
	fillPatch := func(p *scPrefEndpointPatch) (C.int, C.sc_proxy_endpoint_patch_t) {
		if p == nil {
			return 0, C.sc_proxy_endpoint_patch_t{}
		}
		var cp C.sc_proxy_endpoint_patch_t
		if p.SetServer {
			cp.set_server = 1
			if p.Server != "" {
				cp.server = allocCStr(p.Server)
			}
			cp.port = C.int(p.Port)
		}
		if p.SetEnable {
			cp.set_enable = 1
			if p.Enabled {
				cp.enabled = 1
			}
		}
		return 1, cp
	}

	cUpdatesPtr := C.calloc(C.size_t(len(updates)), C.size_t(unsafe.Sizeof(C.sc_proxy_update_t{})))
	if cUpdatesPtr == nil {
		return errors.New("out of memory allocating SCPreferences batch")
	}
	allocs = append(allocs, cUpdatesPtr)
	cUpdates := unsafe.Slice((*C.sc_proxy_update_t)(cUpdatesPtr), len(updates))

	for i, u := range updates {
		cu := &cUpdates[i]
		cu.service = allocCStr(u.Service)
		cu.has_web, cu.web = fillPatch(u.Web)
		cu.has_secure_web, cu.secure_web = fillPatch(u.SecureWeb)
		cu.has_socks, cu.socks = fillPatch(u.SOCKS)
		if u.SetAutoProxyURL {
			cu.set_auto_proxy_url = 1
			if u.AutoProxyURL != "" {
				cu.auto_proxy_url = allocCStr(u.AutoProxyURL)
			}
		}
		if u.SetAutoProxyOn {
			cu.set_auto_proxy_on = 1
			if u.AutoProxyOn {
				cu.auto_proxy_on = 1
			}
		}
		if u.SetAutoDiscovery {
			cu.set_auto_discovery = 1
			if u.AutoDiscoveryOn {
				cu.auto_discovery_on = 1
			}
		}
		if u.SetBypassDomains {
			cu.set_bypass_domains = 1
			if len(u.BypassDomains) > 0 {
				arrPtr := C.calloc(C.size_t(len(u.BypassDomains)), C.size_t(unsafe.Sizeof((*C.char)(nil))))
				if arrPtr == nil {
					return errors.New("out of memory allocating bypass domains")
				}
				allocs = append(allocs, arrPtr)
				cArr := unsafe.Slice((**C.char)(arrPtr), len(u.BypassDomains))
				for j, dom := range u.BypassDomains {
					cArr[j] = allocCStr(dom)
				}
				cu.bypass_domains = (**C.char)(arrPtr)
				cu.bypass_count = C.size_t(len(u.BypassDomains))
			}
		}
	}

	var cErr *C.char
	rc := C.sc_pref_apply_batch((*C.sc_proxy_update_t)(cUpdatesPtr), C.size_t(len(updates)), &cErr)
	if cErr != nil {
		defer C.free(unsafe.Pointer(cErr))
	}
	if rc != 0 {
		if cErr != nil {
			return errors.New(C.GoString(cErr))
		}
		return errors.New("SCPreferences apply failed")
	}
	return nil
}

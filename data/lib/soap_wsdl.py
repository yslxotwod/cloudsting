#!/usr/bin/env python3
"""soap_wsdl.py — read a WSDL and answer three questions, as TSV.

    info   <wsdl>              what the document discloses about the service
    ops    <wsdl>              every operation with its request/response element
    fields <wsdl> <operation>  the fields the request actually carries

Why this exists: a WSDL is an inventory. A service that publishes one
unauthenticated has told any caller the full operation list, the exact request
shape of each, and whether SOAP-level security is required at all. Nothing here
sends a request — 79_soap.sh does that through cs_http, so there is still one
HTTP path in the toolkit.

Design notes that cost real debugging:

  * Prefixes are not stable. Microsoft emits `wsdl:`/`xs:`, Apache emits
    `wsdl:`/`xsd:`, and some hand-written documents use no prefix at all. Every
    match here is on the LOCAL name, never on the prefixed one.
  * WSDL 1.1 puts the operation list on `portType` and the transport on
    `binding`. Reading operations off `binding` misses every operation whose
    binding uses a different name spelling, so `portType` is the source.
  * A request type that `extension base`s another complexType carries the base
    fields too. Flattening only the local sequence silently drops the
    CountryCode/BrandCode/LanguageCode every request is required to send — the
    fields you have to get right before the service will look at anything else.
  * `nillable="true"` and `minOccurs="0"` mean the field may be omitted. The
    `required` column reports that, because a required field is the difference
    between a probe that reaches the business logic and one that is rejected at
    deserialization.
"""

import sys
import xml.etree.ElementTree as ET


def ln(tag):
    """Local name of an ElementTree tag ('{ns}Name' -> 'Name')."""
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1]


def kids(node, name):
    return [c for c in list(node) if ln(c.tag) == name]


def first(node, name):
    for c in list(node):
        if ln(c.tag) == name:
            return c
    return None


def attr_local(node, name):
    """Attribute lookup that ignores the namespace on the attribute name.

    ElementTree spells a namespaced attribute '{ns}name', so a plain
    node.get('element') returns None on a document that writes
    `wsdl:part element="tns:Login"` — and the request element is then lost.
    """
    v = node.get(name)
    if v is not None:
        return v
    for k, val in node.attrib.items():
        if ln(k) == name:
            return val
    return None


class Wsdl:
    def __init__(self, path):
        self.tree = ET.parse(path)
        self.root = self.tree.getroot()
        self.target_ns = attr_local(self.root, "targetNamespace") or ""
        self.elements = {}      # local name -> element node
        self.complex_types = {}  # local name -> complexType node
        self.messages = {}      # local name -> message node
        self.port_types = {}    # local name -> portType node
        self.bindings = []      # binding nodes
        self.services = []      # service nodes
        self.node_ns = {}       # id(node) -> declaring schema targetNamespace
        self.type_qualified = {}  # complexType name -> elementFormDefault=qualified
        self._index()

    def _index(self):
        for schema in [n for n in self.root.iter() if ln(n.tag) == "schema"]:
            # The namespace an element or complexType lives in is the schema's
            # own targetNamespace, and it is NOT the WSDL targetNamespace. A
            # WCF contract splits them: the operation and its wrapper element
            # sit in the service namespace while every request field sits in
            # the DataContract namespace. An envelope that puts all of them in
            # one namespace is answered with a deserialization fault naming
            # the element the receiver expected — which reads like a rejected
            # request when only the spelling was wrong.
            ns = attr_local(schema, "targetNamespace") or ""
            qualified = (attr_local(schema, "elementFormDefault") or "") == "qualified"
            for el in kids(schema, "element"):
                nm = attr_local(el, "name")
                if nm:
                    self.elements[nm] = el
                    self.node_ns[id(el)] = ns
            for ct in kids(schema, "complexType"):
                nm = attr_local(ct, "name")
                if nm:
                    self.complex_types[nm] = ct
                    self.node_ns[id(ct)] = ns
                    self.type_qualified[nm] = qualified
        # An element declared inline inside a complexType belongs to that
        # complexType's schema, so walk again now that every schema is known.
        for ct in self.complex_types.values():
            self._tag_children(ct, self.node_ns.get(id(ct), ""))
        for node in self.root.iter():
            t = ln(node.tag)
            nm = attr_local(node, "name")
            if t == "message" and nm:
                self.messages[nm] = node
            elif t == "portType" and nm:
                self.port_types[nm] = node
            elif t == "binding":
                self.bindings.append(node)
            elif t == "service":
                self.services.append(node)

    def _tag_children(self, ct, ns):
        """Give every inline element declaration the schema its owner lives in."""
        for node in ct.iter():
            if ln(node.tag) == "element" and attr_local(node, "name"):
                self.node_ns.setdefault(id(node), ns)
                # form="unqualified" overrides the schema default
                if (attr_local(node, "form") or "") == "unqualified":
                    self.node_ns[id(node)] = ""

    # ── operations ─────────────────────────────────────────────────
    def operations(self):
        """[(op_name, input_element, output_element, soap_action)]

        The input element is resolved through portType -> message -> part
        element. A document-style service names it explicitly; an rpc-style one
        names a type instead, and then the element is the operation name.
        """
        out = []
        actions = self._soap_actions()
        for pt_name, pt in self.port_types.items():
            for op in kids(pt, "operation"):
                op_name = attr_local(op, "name")
                if not op_name:
                    continue
                in_el = self._message_element(first(op, "input"))
                out_el = self._message_element(first(op, "output"))
                out.append((
                    op_name,
                    in_el or op_name,
                    out_el or (op_name + "Response"),
                    actions.get(op_name, ""),
                ))
        return out

    def _soap_actions(self):
        acts = {}
        for b in self.bindings:
            for op in kids(b, "operation"):
                nm = attr_local(op, "name")
                if not nm:
                    continue
                for c in list(op):
                    if ln(c.tag) in ("operation", "operation"):  # soap:operation
                        a = attr_local(c, "soapAction")
                        if a is not None:
                            acts[nm] = a
        return acts

    def _message_element(self, io_node):
        if io_node is None:
            return None
        msg_name = (attr_local(io_node, "message") or "").rsplit(":", 1)[-1]
        msg = self.messages.get(msg_name)
        if msg is None:
            return None
        for part in kids(msg, "part"):
            el = attr_local(part, "element")
            if el:
                return el.rsplit(":", 1)[-1]
        return None

    # ── request fields ─────────────────────────────────────────────
    def fields(self, operation):
        """[(field, type, required)] for the request element of `operation`.

        Follows an `extension base` chain so inherited fields appear first, in
        the order the service serializes them.
        """
        in_el = None
        for op_name, el, _out, _a in self.operations():
            if op_name == operation:
                in_el = el
                break
        if in_el is None:
            return []
        wrapper = self.elements.get(in_el)
        if wrapper is None:
            return []
        inner = first(wrapper, "complexType")
        holder = inner if inner is not None else wrapper
        if inner is None:
            t = (attr_local(wrapper, "type") or "").rsplit(":", 1)[-1]
            if t in self.complex_types:
                holder = self.complex_types[t]
        rows = []
        self._collect_fields(holder, rows, set())
        # The unwrap: a document-style operation wraps the real request in one
        # parameter named after the operation body (objGetVoucherDetailsRequest
        # and friends). Reporting the wrapper as a field is noise; the fields
        # that matter are its children.
        if len(rows) == 1 and not rows[0][2]:
            nm, tp, _req = rows[0]
            sub = self.complex_types.get(tp)
            if sub is not None:
                rows = []
                self._collect_fields(sub, rows, set())
        return rows

    def _collect_fields(self, ct, rows, seen):
        if ct is None or id(ct) in seen:
            return
        seen = set(seen) | {id(ct)}
        base_name = None
        cc = first(ct, "complexContent")
        ext = None
        if cc is not None:
            ext = first(cc, "extension")
            if ext is not None:
                base_name = (attr_local(ext, "base") or "").rsplit(":", 1)[-1]
        if base_name and base_name in self.complex_types:
            self._collect_fields(self.complex_types[base_name], rows, seen)
        # A derived type keeps its own fields INSIDE the extension node, not
        # beside it. Walking only the complexType's direct children therefore
        # returns the inherited base fields and silently drops every field the
        # derived type adds — which is precisely the set that names the
        # business operation (SerialNumber, VoucherPin, UserName, Password).
        scope = ext if ext is not None else ct
        for part in [c for c in list(scope) if ln(c.tag) in ("sequence", "all", "choice")]:
            for el in kids(part, "element"):
                nm = attr_local(el, "name")
                if not nm:
                    continue
                tp = (attr_local(el, "type") or "xs:string").rsplit(":", 1)[-1]
                if ln(el.tag) != "element":
                    continue
                min_occ = attr_local(el, "minOccurs") or "1"
                nillable = (attr_local(el, "nillable") or "false").lower() == "true"
                required = not (nillable or min_occ == "0")
                rows.append((nm, tp, required))
        # An inline complexType on a field is a nested struct; report it as such
        # rather than pretending it is a scalar the probe can fill.
        return

    def request_shape(self, operation):
        """The document structure a caller has to build for `operation`.

        Rows:
            param  <param-name> <type>
            field  <param-name> <field> <type> <required 0|1>

        A document-style WCF operation wraps the real request in exactly one
        parameter element whose name is the service's own (`objGet-
        VoucherDetailsRequest`), and that name is NOT the operation name. An
        envelope that guesses it from the operation gets a SOAP fault naming
        the element the receiver expected, which looks like a rejection of our
        request when it is only a rejection of our spelling.
        """
        in_el = None
        for op_name, el, _out, _a in self.operations():
            if op_name == operation:
                in_el = el
                break
        if in_el is None:
            return []
        wrapper = self.elements.get(in_el)
        if wrapper is None:
            return []
        holder = first(wrapper, "complexType")
        if holder is None:
            t = (attr_local(wrapper, "type") or "").rsplit(":", 1)[-1]
            holder = self.complex_types.get(t)
        if holder is None:
            return []
        scope = holder
        params = []
        for part in [c for c in list(scope) if ln(c.tag) in ("sequence", "all", "choice")]:
            for el in kids(part, "element"):
                nm = attr_local(el, "name")
                if nm:
                    params.append((nm, (attr_local(el, "type") or "string").rsplit(":", 1)[-1]))
        rows = []
        for nm, tp in params:
            rows.append(("param", nm, tp, ""))
            sub = self.complex_types.get(tp)
            if sub is not None:
                f = []
                self._collect_fields(sub, f, set())
                for fn, ft, req in f:
                    rows.append(("field", nm, fn, ft, "1" if req else "0"))
        return rows

    # ── document-level disclosure ──────────────────────────────────
    def info(self):
        rows = [("target_namespace", self.target_ns)]
        # Transport + address come off the binding/service, which is where a
        # client is told how to reach the service.
        style, transport, addr, ver = "", "", "", ""
        for b in self.bindings:
            for c in list(b):
                # soap:binding carries style and transport. Its local name is
                # 'binding', the same as the enclosing wsdl:binding, so the
                # match has to be on the CHILD, not on the node.
                if ln(c.tag) == "binding":
                    style = style or (attr_local(c, "style") or "")
                    transport = transport or (attr_local(c, "transport") or "")
        for svc in self.services:
            for port in kids(svc, "port"):
                for c in list(port):
                    if ln(c.tag) == "address":
                        addr = attr_local(c, "location") or ""
        # SOAP version: soap12 namespace anywhere means SOAP 1.2.
        blob = ET.tostring(self.root, encoding="unicode")
        ver = "1.2" if "soap12" in blob or "soap-envelope" in blob and "soap12" in blob else "1.1"
        if "http://schemas.xmlsoap.org/wsdl/soap/" in blob and "http://schemas.xmlsoap.org/wsdl/soap12/" not in blob:
            ver = "1.1"
        rows += [
            ("service_address", addr),
            # An omitted style is not a missing answer: WSDL 1.1 defaults it to
            # document. Reporting '' makes a reader think the document was
            # unparseable when it was merely terse.
            ("binding_style", style or "document(default)"),
            ("soap_version", ver),
            ("transport", transport),
            ("operation_count", str(len(self.operations()))),
            ("message_count", str(len(self.messages))),
            ("complex_type_count", str(len(self.complex_types))),
        ]
        # Whether the contract asks for any SOAP header at all. A service with
        # no declared header and no WS-Security policy has put authentication
        # inside the message body or nowhere; both are worth knowing before a
        # single request is sent.
        hdrs = [n for n in self.root.iter() if ln(n.tag) == "header"]
        rows.append(("declared_soap_headers", str(len(hdrs))))
        # Only a real security namespace counts. Matching the bare words
        # "Security" or "policy" in the document text fired on this very WSDL,
        # which declares no headers and no policy at all — the words came from
        # a `Security` schema element and a filename. A marker that fires on
        # healthy services is worse than no marker.
        ns_markers = [
            ("wssecurity",
             "oasis-200401-wss-wssecurity-secext"),
            ("wssecurity-2002",
             "schemas.xmlsoap.org/ws/2002/12/secext"),
            ("ws-policy",
             "schemas.xmlsoap.org/ws/2004/09/policy"),
            ("ws-policy-2006",
             "w3.org/ns/ws-policy"),
            ("ws-trust",
             "docs.oasis-open.org/ws-sx/ws-trust"),
        ]
        wssec = [name for name, needle in ns_markers if needle in blob]
        # And the token profiles, which only exist inside a security policy.
        for tok in ("UsernameToken", "X509Token", "SAMLToken", "KerberosToken"):
            if tok in blob:
                wssec.append(tok)
        rows.append(("ws_security_markers", ",".join(wssec)))
        return rows


    # ── request envelope ───────────────────────────────────────────
    def envelope(self, operation, values):
        """A SOAP 1.1 envelope for `operation` with the right namespace on
        every element, which is the part every hand-built probe gets wrong.

        Returns (xml, action, problems). `problems` names required fields left
        without a value, so a caller cannot mistake "I sent nothing" for "the
        service refused me".
        """
        in_el = out_el = action = ""
        for op_name, el, out, act in self.operations():
            if op_name == operation:
                in_el, out_el, action = el, out, act
                break
        if in_el is None:
            return "", "", ["operation-not-in-wsdl"]
        wrapper = self.elements.get(in_el)
        if wrapper is None:
            return "", action, ["request-element-undeclared"]
        wrapper_name = attr_local(wrapper, "name") or in_el
        svc_ns = self.node_ns.get(id(wrapper)) or self.target_ns

        problems = []
        used = {svc_ns}

        def render(elnode):
            nm = attr_local(elnode, "name")
            ns = self.node_ns.get(id(elnode), svc_ns)
            used.add(ns)
            tn = (attr_local(elnode, "type") or "").rsplit(":", 1)[-1]
            req = (attr_local(elnode, "minOccurs") or "1") != "0"
            sub = self.find_type(tn)
            p = self._pfx(ns)
            if sub is None:
                v = values.get(nm)
                if v is None:
                    if req:
                        problems.append(nm)
                    # Emit the element EMPTY rather than omitting it. These
                    # contracts are xs:sequence, and a WCF DataContract
                    # deserializer streams in order: a missing middle field
                    # makes every later field land on the wrong name, and the
                    # fault blames the field it never saw ("Expecting element
                    # 'CountryCode'") instead of the one that was absent.
                    return f'<{p}:{nm}/>'
                return f'<{p}:{nm}>{_xml_esc(v)}</{p}:{nm}>'
            inner = "".join(render(k) for k in self._seq_elements(sub))
            if not inner and req and not any(x is not None for x in [values.get(nm)]):
                problems.append(nm)
            return f'<{p}:{nm}>{inner}</{p}:{nm}>'

        holder = first(wrapper, "complexType")
        if holder is None:
            holder = self.find_type((attr_local(wrapper, "type") or "").rsplit(":", 1)[-1])
        body = ""
        if holder is not None:
            body = "".join(render(k) for k in self._seq_elements(holder))

        root_pfx = self._pfx(svc_ns)
        decls = "".join(
            f' xmlns:{self._pfx(ns)}="{_xml_esc(ns)}"' for ns in sorted(used) if ns
        )
        xml = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"'
            + decls + "><soap:Body>"
            # one element only: the WSDL input element IS the wrapper the
            # service deserializes. Emitting an extra level around it produces
            # a fault that names the element the receiver expected, which
            # reads like a rejected request when only the nesting was wrong.
            + f'<{root_pfx}:{operation}>'
            + body
            + f'</{root_pfx}:{operation}>'
            + "</soap:Body></soap:Envelope>"
        )
        return xml, action, problems

    def find_type(self, name):
        """complexType by local name, tolerating a prefixed reference."""
        if not name:
            return None
        return self.complex_types.get(name.rsplit(":", 1)[-1])

    def _seq_elements(self, ct):
        """The element declarations of a complexType, base fields first.

        A derived type keeps its own fields inside the extension node, so
        walking only the complexType's direct children returns the inherited
        base fields and drops every field the derived type adds — exactly the
        set that names the business operation.
        """
        out, seen = [], set()

        def walk(node):
            if node is None or id(node) in seen:
                return
            seen.add(id(node))
            cc = first(node, "complexContent")
            ext = first(cc, "extension") if cc is not None else None
            if ext is not None:
                walk(self.find_type((attr_local(ext, "base") or "").rsplit(":", 1)[-1]))
            scope = ext if ext is not None else node
            for part in [c for c in list(scope) if ln(c.tag) in ("sequence", "all", "choice")]:
                out.extend(kids(part, "element"))

        walk(ct)
        return out

    def _pfx(self, ns):
        if not hasattr(self, "_pfxmap"):
            self._pfxmap = {}
        if ns not in self._pfxmap:
            self._pfxmap[ns] = "ns%d" % len(self._pfxmap)
        return self._pfxmap[ns]


def _xml_esc(v):
    return (str(v).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def emit(rows):
    for r in rows:
        print("\t".join(str(x) for x in r))


def main(argv):
    if len(argv) < 3:
        print("usage: soap_wsdl.py info|ops|fields|request|envelope <wsdl> [operation] [K=V ...]", file=sys.stderr)
        return 2
    cmd, path = argv[1], argv[2]
    try:
        w = Wsdl(path)
    except Exception as e:                                   # noqa: BLE001
        print(f"error\tunparseable\t{e}", file=sys.stderr)
        return 1
    if cmd == "info":
        emit(w.info())
        return 0
    if cmd == "ops":
        emit(w.operations())
        return 0
    if cmd == "fields":
        if len(argv) < 4:
            print("usage: soap_wsdl.py fields <wsdl> <operation>", file=sys.stderr)
            return 2
        emit(w.fields(argv[3]))
        return 0
    if cmd == "envelope":
        if len(argv) < 4:
            print("usage: soap_wsdl.py envelope <wsdl> <operation> [K=V ...]", file=sys.stderr)
            return 2
        vals = {}
        for a in argv[4:]:
            if "=" in a:
                k, v = a.split("=", 1)
                vals[k] = v
        xml, action, problems = w.envelope(argv[3], vals)
        print("action\t" + action)
        print("problems\t" + ",".join(problems))
        print("xml\t" + xml)
        return 0
    if cmd == "request":
        if len(argv) < 4:
            print("usage: soap_wsdl.py request <wsdl> <operation>", file=sys.stderr)
            return 2
        emit(w.request_shape(argv[3]))
        return 0
    print(f"unknown command {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))

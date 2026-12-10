// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import "text/template"

// sprigFunctionNames lists the functions of github.com/Masterminds/sprig/v3
// (v3.3.0) that the debug session template renderer provides: sprig.FuncMap()
// without env and expandenv. Parsing a template only needs the function names,
// so the API module does not depend on sprig.
var sprigFunctionNames = []string{
	"abbrev", "abbrevboth", "add", "add1", "add1f", "addf", "adler32sum", "ago", "all", "any",
	"append", "atoi", "b32dec", "b32enc", "b64dec", "b64enc", "base", "bcrypt", "biggest",
	"buildCustomCert", "camelcase", "cat", "ceil", "chunk", "clean", "coalesce", "compact", "concat",
	"contains", "date", "dateInZone", "dateModify", "date_in_zone", "date_modify", "decryptAES",
	"deepCopy", "deepEqual", "default", "derivePassword", "dict", "dig", "dir", "div", "divf",
	"duration", "durationRound", "empty", "encryptAES", "ext", "fail", "first", "float64", "floor",
	"fromJson", "genCA", "genCAWithKey", "genPrivateKey", "genSelfSignedCert",
	"genSelfSignedCertWithKey", "genSignedCert", "genSignedCertWithKey", "get", "getHostByName",
	"has", "hasKey", "hasPrefix", "hasSuffix", "hello", "htmlDate", "htmlDateInZone", "htpasswd",
	"indent", "initial", "initials", "int", "int64", "isAbs", "join", "kebabcase", "keys", "kindIs",
	"kindOf", "last", "list", "lower", "max", "maxf", "merge", "mergeOverwrite", "min", "minf", "mod",
	"mul", "mulf", "mustAppend", "mustChunk", "mustCompact", "mustDateModify", "mustDeepCopy",
	"mustFirst", "mustFromJson", "mustHas", "mustInitial", "mustLast", "mustMerge",
	"mustMergeOverwrite", "mustPrepend", "mustPush", "mustRegexFind", "mustRegexFindAll",
	"mustRegexMatch", "mustRegexReplaceAll", "mustRegexReplaceAllLiteral", "mustRegexSplit",
	"mustRest", "mustReverse", "mustSlice", "mustToDate", "mustToJson", "mustToPrettyJson",
	"mustToRawJson", "mustUniq", "mustWithout", "must_date_modify", "nindent", "nospace", "now",
	"omit", "osBase", "osClean", "osDir", "osExt", "osIsAbs", "pick", "pluck", "plural", "prepend",
	"push", "quote", "randAlpha", "randAlphaNum", "randAscii", "randBytes", "randInt", "randNumeric",
	"regexFind", "regexFindAll", "regexMatch", "regexQuoteMeta", "regexReplaceAll",
	"regexReplaceAllLiteral", "regexSplit", "repeat", "replace", "rest", "reverse", "round", "semver",
	"semverCompare", "seq", "set", "sha1sum", "sha256sum", "sha512sum", "shuffle", "slice",
	"snakecase", "sortAlpha", "split", "splitList", "splitn", "squote", "sub", "subf", "substr",
	"swapcase", "ternary", "title", "toDate", "toDecimal", "toJson", "toPrettyJson", "toRawJson",
	"toString", "toStrings", "trim", "trimAll", "trimPrefix", "trimSuffix", "trimall", "trunc",
	"tuple", "typeIs", "typeIsLike", "typeOf", "uniq", "unixEpoch", "unset", "until", "untilStep",
	"untitle", "upper", "urlJoin", "urlParse", "uuidv4", "values", "without", "wrap", "wrapWith",
}

// breakglassTemplateFunctionNames are the non-sprig functions the syntax
// check accepts: the renderer's own functions (its indent and nindent replace
// sprig's, so they are in the list above) plus toYaml, fromYaml and
// resourceQuantity, which the check has always accepted but the renderer does
// not provide.
var breakglassTemplateFunctionNames = []string{
	"yamlQuote", "toYaml", "fromYaml", "resourceQuantity", "truncName", "k8sName",
	"parseQuantity", "formatQuantity", "required", "yamlSafe",
}

// TemplateSyntaxFunctionNames returns the names of the functions that the
// template syntax check accepts. The root module test
// TestTemplateSyntaxKnowsRendererFunctions requires them to equal the debug
// template renderer's functions plus toYaml, fromYaml and resourceQuantity.
func TemplateSyntaxFunctionNames() []string {
	names := make([]string, 0, len(sprigFunctionNames)+len(breakglassTemplateFunctionNames))
	names = append(names, sprigFunctionNames...)
	return append(names, breakglassTemplateFunctionNames...)
}

// templateSyntaxFuncs returns a function map with a stub for every template
// function. text/template checks only that a called function exists when it
// parses a template, so the stubs are enough for a syntax check.
func templateSyntaxFuncs() template.FuncMap {
	stub := func(...any) any { return nil }
	names := TemplateSyntaxFunctionNames()
	funcs := make(template.FuncMap, len(names))
	for _, name := range names {
		funcs[name] = stub
	}
	return funcs
}

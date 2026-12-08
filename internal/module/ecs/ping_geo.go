package ecs

import (
	"math"
	"regexp"
	"strconv"
	"strings"
)

// PingNodeItem represents a single nationwide/regional Ping probe result (e.g. `电信天津 81`, `电信Suzhou5G 9999`).
type PingNodeItem struct {
	Name      string `json:"name"`       // Cleaned node label, e.g. "电信天津", "电信Suzhou5G", "移动广西壮族"
	Carrier   string `json:"carrier"`    // "中国电信" | "中国联通" | "中国移动" | "其他"
	Province  string `json:"province"`   // Canonical province short name ("北京".."新疆", "香港", "澳门", "台湾") or ""
	Region    string `json:"region"`     // "华东地区" | "华南地区" | "华中地区" | "华北地区" | "西南地区" | "西北地区" | "东北地区" | "港澳台" | "海外地区"
	LatencyMs int    `json:"latency_ms"` // Rounded latency in ms, or 9999 when timed out
	Timeout   bool   `json:"timeout"`    // true when LatencyMs >= 9000 or <= 0 or explicit timeout text
}

var (
	pingPipeCellRe   = regexp.MustCompile(`^([^|:：]+?)\s+(?:([0-9]{1,5}(?:\.[0-9]+)?)\s*(?:ms)?|(超时|timeout|TIMEOUT))$`)
	pingInlineCellRe = regexp.MustCompile(`((?:中国)?(?:电信|联通|移动|广电)[^\s|0-9:：]{1,16}(?:[0-9A-Za-z]{0,12})?)\s+([0-9]{1,5})(?:\s*ms)?\b`)
	trailingDigitsRe = regexp.MustCompile(`[0-9]+$`)
)

type provinceDef struct {
	canonical string
	region    string
	keywords  []string // Chinese names, major cities, and lowercase English/pinyin aliases
}

// Ordered so longer / potentially ambiguous tokens (e.g. "黑龙江", "内蒙古", "shaanxi") are matched safely.
var chinaProvinceDefs = []provinceDef{
	{
		canonical: "黑龙江",
		region:    "东北地区",
		keywords:  []string{"黑龙江", "哈尔滨", "齐齐哈尔", "牡丹江", "佳木斯", "大庆", "鸡西", "双鸭山", "伊春", "七台河", "鹤岗", "黑河", "绥化", "heilongjiang", "harbin", "haerbin", "daqing", "qiqihar"},
	},
	{
		canonical: "内蒙古",
		region:    "华北地区",
		keywords:  []string{"内蒙古", "内蒙", "呼和浩特", "包头", "乌海", "赤峰", "通辽", "鄂尔多斯", "呼伦贝尔", "巴彦淖尔", "乌兰察布", "兴安", "锡林郭勒", "阿拉善", "neimenggu", "innermongolia", "hohhot", "huhehaote", "baotou", "chifeng", "ordos"},
	},
	{
		canonical: "北京",
		region:    "华北地区",
		keywords:  []string{"北京", "beijing"},
	},
	{
		canonical: "天津",
		region:    "华北地区",
		keywords:  []string{"天津", "tianjin"},
	},
	{
		canonical: "河北",
		region:    "华北地区",
		keywords:  []string{"河北", "石家庄", "唐山", "秦皇岛", "邯郸", "邢台", "保定", "张家口", "承德", "沧州", "廊坊", "衡水", "雄安", "hebei", "shijiazhuang", "tangshan", "baoding", "langfang", "handan", "cangzhou"},
	},
	{
		canonical: "陕西",
		region:    "西北地区",
		keywords:  []string{"陕西", "西安", "铜川", "宝鸡", "咸阳", "渭南", "延安", "汉中", "榆林", "安康", "商洛", "shaanxi", "xi'an", "xianyang", "baoji", "weinan", "yulin", "hanzhong", "xian"},
	},
	{
		canonical: "山西",
		region:    "华北地区",
		keywords:  []string{"山西", "太原", "大同", "阳泉", "长治", "晋城", "朔州", "晋中", "运城", "忻州", "临汾", "吕梁", "shanxi", "taiyuan", "datong", "jinzhong", "changzhi", "linfen", "yuncheng"},
	},
	{
		canonical: "辽宁",
		region:    "东北地区",
		keywords:  []string{"辽宁", "沈阳", "大连", "鞍山", "抚顺", "本溪", "丹东", "锦州", "营口", "阜新", "辽阳", "盘锦", "铁岭", "朝阳", "葫芦岛", "liaoning", "shenyang", "dalian", "anshan", "jinzhou", "yingkou"},
	},
	{
		canonical: "吉林",
		region:    "东北地区",
		keywords:  []string{"吉林", "长春", "四平", "辽源", "通化", "白山", "松原", "白城", "延边", "延吉", "jilin", "changchun", "siping", "yanbian"},
	},
	{
		canonical: "上海",
		region:    "华东地区",
		keywords:  []string{"上海", "shanghai"},
	},
	{
		canonical: "江苏",
		region:    "华东地区",
		keywords:  []string{"江苏", "南京", "无锡", "徐州", "常州", "苏州", "南通", "连云港", "淮安", "盐城", "扬州", "镇江", "泰州", "宿迁", "昆山", "常熟", "江阴", "jiangsu", "nanjing", "suzhou", "zhenjiang", "yangzhou", "wuxi", "changzhou", "xuzhou", "nantong", "lianyungang", "huaian", "yancheng", "suqian", "kunshan"},
	},
	{
		canonical: "浙江",
		region:    "华东地区",
		keywords:  []string{"浙江", "杭州", "宁波", "温州", "嘉兴", "湖州", "绍兴", "金华", "衢州", "舟山", "台州", "丽水", "义乌", "zhejiang", "hangzhou", "ningbo", "wenzhou", "jiaxing", "huzhou", "shaoxing", "jinhua", "taizhou", "zhoushan"},
	},
	{
		canonical: "安徽",
		region:    "华东地区",
		keywords:  []string{"安徽", "合肥", "芜湖", "蚌埠", "淮南", "马鞍山", "淮北", "铜陵", "安庆", "黄山", "滁州", "阜阳", "宿州", "六安", "亳州", "池州", "宣城", "anhui", "hefei", "wuhu", "bengbu", "fuyang", "anqing"},
	},
	{
		canonical: "福建",
		region:    "华东地区",
		keywords:  []string{"福建", "福州", "厦门", "莆田", "三明", "泉州", "漳州", "南平", "龙岩", "宁德", "fujian", "fuzhou", "xiamen", "quanzhou", "zhangzhou", "putian"},
	},
	{
		canonical: "江西",
		region:    "华东地区",
		keywords:  []string{"江西", "南昌", "景德镇", "萍乡", "九江", "新余", "鹰潭", "赣州", "吉安", "宜春", "抚州", "上饶", "jiangxi", "nanchang", "ganzhou", "jiujiang", "shangrao"},
	},
	{
		canonical: "山东",
		region:    "华东地区",
		keywords:  []string{"山东", "济南", "青岛", "淄博", "枣庄", "东营", "烟台", "潍坊", "济宁", "泰安", "威海", "日照", "临沂", "德州", "聊城", "滨州", "菏泽", "shandong", "jinan", "qingdao", "yantai", "weifang", "zibo", "rizhao", "linyi", "weihai", "jining"},
	},
	{
		canonical: "河南",
		region:    "华中地区",
		keywords:  []string{"河南", "郑州", "开封", "洛阳", "平顶山", "安阳", "鹤壁", "新乡", "焦作", "濮阳", "许昌", "漯河", "三门峡", "南阳", "商丘", "信阳", "周口", "驻马店", "济源", "henan", "zhengzhou", "luoyang", "nanyang", "xinxiang", "xuchang"},
	},
	{
		canonical: "湖北",
		region:    "华中地区",
		keywords:  []string{"湖北", "武汉", "黄石", "十堰", "宜昌", "襄阳", "鄂州", "荆门", "孝感", "荆州", "黄冈", "咸宁", "随州", "恩施", "仙桃", "潜江", "hubei", "wuhan", "xiangyang", "yichang", "jingzhou", "xianning", "xiaogan"},
	},
	{
		canonical: "湖南",
		region:    "华中地区",
		keywords:  []string{"湖南", "长沙", "株洲", "湘潭", "衡阳", "邵阳", "岳阳", "常德", "张家界", "益阳", "郴州", "永州", "怀化", "娄底", "湘西", "hunan", "changsha", "zhuzhou", "hengyang", "shaoyang", "yueyang", "changde"},
	},
	{
		canonical: "广东",
		region:    "华南地区",
		keywords:  []string{"广东", "广州", "韶关", "深圳", "珠海", "汕头", "佛山", "江门", "湛江", "茂名", "肇庆", "惠州", "梅州", "汕尾", "河源", "阳江", "清远", "东莞", "中山", "潮州", "揭阳", "云浮", "guangdong", "guangzhou", "shenzhen", "dongguan", "foshan", "zhuhai", "zhongshan", "huizhou", "shantou", "jiangmen", "zhanjiang"},
	},
	{
		canonical: "广西",
		region:    "华南地区",
		keywords:  []string{"广西", "南宁", "柳州", "桂林", "梧州", "北海", "防城港", "钦州", "贵港", "玉林", "百色", "贺州", "河池", "来宾", "崇左", "guangxi", "nanning", "liuzhou", "guilin", "wuzhou", "beihai"},
	},
	{
		canonical: "海南",
		region:    "华南地区",
		keywords:  []string{"海南", "海口", "三亚", "三沙", "儋州", "琼海", "文昌", "hainan", "haikou", "sanya"},
	},
	{
		canonical: "重庆",
		region:    "西南地区",
		keywords:  []string{"重庆", "chongqing"},
	},
	{
		canonical: "四川",
		region:    "西南地区",
		keywords:  []string{"四川", "成都", "自贡", "攀枝花", "泸州", "德阳", "绵阳", "广元", "遂宁", "内江", "乐山", "南充", "眉山", "宜宾", "广安", "达州", "雅安", "巴中", "资阳", "阿坝", "甘孜", "凉山", "sichuan", "chengdu", "mianyang", "deyang", "yibin", "luzhou", "nanchong"},
	},
	{
		canonical: "贵州",
		region:    "西南地区",
		keywords:  []string{"贵州", "贵阳", "六盘水", "遵义", "安顺", "毕节", "铜仁", "黔西南", "黔东南", "黔南", "guizhou", "guiyang", "zunyi"},
	},
	{
		canonical: "云南",
		region:    "西南地区",
		keywords:  []string{"云南", "昆明", "曲靖", "玉溪", "保山", "昭通", "丽江", "普洱", "临沧", "楚雄", "红河", "文山", "西双版纳", "大理", "德宏", "怒江", "迪庆", "yunnan", "kunming", "qujing", "dali", "lijiang"},
	},
	{
		canonical: "西藏",
		region:    "西南地区",
		keywords:  []string{"西藏", "拉萨", "日喀则", "昌都", "林芝", "山南", "那曲", "阿里", "xizang", "tibet", "lhasa", "lasa"},
	},
	{
		canonical: "甘肃",
		region:    "西北地区",
		keywords:  []string{"甘肃", "兰州", "嘉峪关", "金昌", "白银", "天水", "武威", "张掖", "平凉", "酒泉", "庆阳", "定西", "陇南", "临夏", "甘南", "gansu", "lanzhou", "tianshui", "jiuquan"},
	},
	{
		canonical: "青海",
		region:    "西北地区",
		keywords:  []string{"青海", "西宁", "海东", "海北", "黄南", "海南藏族", "果洛", "玉树", "海西", "格尔木", "qinghai", "xining"},
	},
	{
		canonical: "宁夏",
		region:    "西北地区",
		keywords:  []string{"宁夏", "银川", "石嘴山", "吴忠", "固原", "中卫", "ningxia", "yinchuan"},
	},
	{
		canonical: "新疆",
		region:    "西北地区",
		keywords:  []string{"新疆", "乌鲁木齐", "克拉玛依", "吐鲁番", "哈密", "昌吉", "博尔塔拉", "巴音郭楞", "阿克苏", "克孜勒苏", "喀什", "和田", "伊犁", "塔城", "阿勒泰", "石河子", "库尔勒", "xinjiang", "urumqi", "wulumuqi", "karamay", "kashi", "hotan", "hetian", "aksu", "yili"},
	},
	{
		canonical: "香港",
		region:    "港澳台",
		keywords:  []string{"香港", "hongkong", "hong kong"},
	},
	{
		canonical: "澳门",
		region:    "港澳台",
		keywords:  []string{"澳门", "澳門", "macau", "macao"},
	},
	{
		canonical: "台湾",
		region:    "港澳台",
		keywords:  []string{"台湾", "臺灣", "台北", "新北", "台中", "台南", "高雄", "桃园", "新竹", "基隆", "嘉义", "花莲", "taiwan", "taipei", "kaohsiung", "taichung"},
	},
}

// extractPingNodesFromLine parses pipe-delimited or space-aligned goecs / ITDOG Ping matrix lines.
// When requirePipe is true (used for unbannered/raw paste sections), only pipe-delimited lines with explicit carrier labels are accepted.
func extractPingNodesFromLine(line string, requirePipe bool) []PingNodeItem {
	trim := strings.TrimSpace(line)
	if trim == "" || speedUnitRe.MatchString(trim) {
		return nil
	}
	low := strings.ToLower(trim)
	if strings.Contains(low, "iops") || strings.Contains(low, "traceroute") {
		return nil
	}

	var out []PingNodeItem
	if strings.Contains(trim, "|") {
		parts := strings.Split(trim, "|")
		for _, rawPart := range parts {
			cell := strings.TrimSpace(rawPart)
			if cell == "" {
				continue
			}
			m := pingPipeCellRe.FindStringSubmatch(cell)
			if len(m) != 4 {
				continue
			}
			label := strings.TrimSpace(m[1])
			node, ok := buildPingNodeItem(label, m[2], m[3] != "", requirePipe)
			if ok {
				out = append(out, node)
			}
		}
		return out
	}

	if requirePipe {
		return nil
	}

	for _, m := range pingInlineCellRe.FindAllStringSubmatch(trim, -1) {
		if node, ok := buildPingNodeItem(m[1], m[2], false, false); ok {
			out = append(out, node)
		}
	}
	return out
}

func buildPingNodeItem(rawLabel, numStr string, explicitTimeout bool, requireCarrier bool) (PingNodeItem, bool) {
	label := strings.TrimSpace(rawLabel)
	if label == "" {
		return PingNodeItem{}, false
	}

	carrier := detectPingCarrier(label)
	province, region := resolveChinaProvinceAndRegion(label)
	if requireCarrier && carrier == "其他" {
		return PingNodeItem{}, false
	}
	if carrier == "其他" && province == "" && region == "" {
		return PingNodeItem{}, false
	}
	if region == "" {
		region = "海外地区"
	}

	lat := 9999
	timeout := explicitTimeout
	if !explicitTimeout {
		f, err := strconv.ParseFloat(numStr, 64)
		if err != nil {
			return PingNodeItem{}, false
		}
		lat = int(math.Round(f))
		if lat >= 9000 || lat <= 0 {
			timeout = true
			if lat <= 0 {
				lat = 9999
			}
		}
	}

	return PingNodeItem{
		Name:      label,
		Carrier:   carrier,
		Province:  province,
		Region:    region,
		LatencyMs: lat,
		Timeout:   timeout,
	}, true
}

func detectPingCarrier(label string) string {
	low := strings.ToLower(label)
	switch {
	case strings.Contains(label, "电信") || strings.HasPrefix(low, "ct-") || strings.HasPrefix(low, "chinanet") || strings.Contains(low, "telecom"):
		return "中国电信"
	case strings.Contains(label, "联通") || strings.HasPrefix(low, "cu-") || strings.Contains(low, "unicom"):
		return "中国联通"
	case strings.Contains(label, "移动") || strings.HasPrefix(low, "cm-") || strings.Contains(low, "cmcc") || strings.Contains(low, "mobile"):
		return "中国移动"
	default:
		return "其他"
	}
}

func resolveChinaProvinceAndRegion(label string) (province string, region string) {
	cleaned := label
	for _, token := range []string{
		"中国电信", "中国联通", "中国移动", "中国广电",
		"电信", "联通", "移动", "广电",
		"5G", "5g", "4G", "4g", "IPV4", "IPV6", "ipv4", "ipv6", "v4", "v6", "BGP", "bgp",
		"壮族自治区", "回族自治区", "维吾尔自治区", "自治区", "特别行政区",
		"壮族", "回族", "维吾尔",
	} {
		cleaned = strings.ReplaceAll(cleaned, token, "")
	}
	cleaned = strings.TrimSpace(cleaned)
	cleaned = trailingDigitsRe.ReplaceAllString(cleaned, "")
	cleaned = strings.TrimSpace(cleaned)
	cleanedNoSuffix := strings.TrimSuffix(strings.TrimSuffix(cleaned, "省"), "市")
	low := strings.ToLower(cleanedNoSuffix)

	// Pass 1: Direct canonical province name match (handles e.g. "山东日照", "广西南宁", "黑龙江")
	for _, pd := range chinaProvinceDefs {
		if strings.Contains(cleanedNoSuffix, pd.canonical) {
			return pd.canonical, pd.region
		}
	}

	// Pass 2a: Exact city name or ASCII pinyin match first (prevents short prefix collisions like "xian" vs "xianning")
	for _, pd := range chinaProvinceDefs {
		for _, kw := range pd.keywords {
			if isASCIIAlpha(kw) {
				if low == kw {
					return pd.canonical, pd.region
				}
			} else if cleanedNoSuffix == kw {
				return pd.canonical, pd.region
			}
		}
	}

	// Pass 2b: Substring city name or long ASCII pinyin (>=5 chars) match
	for _, pd := range chinaProvinceDefs {
		for _, kw := range pd.keywords {
			if isASCIIAlpha(kw) {
				if len(kw) >= 5 && strings.Contains(low, kw) {
					return pd.canonical, pd.region
				}
			} else if strings.Contains(cleanedNoSuffix, kw) {
				return pd.canonical, pd.region
			}
		}
	}

	// Overseas geographic probe labels (e.g. TG-DC3 MIA USA, TG-DC5 Singapore, Tokyo, Frankfurt)
	if strings.HasPrefix(low, "tg-dc") {
		return "", "海外地区"
	}
	for _, ov := range []string{"日本", "东京", "大阪", "新加坡", "美国", "德国", "英国", "韩国", "首尔", "俄罗斯", "荷兰", "法兰克福", "洛杉矶", "圣何塞", "西雅图", "伦敦", "tokyo", "singapore", "seoul", "frankfurt"} {
		if strings.Contains(low, ov) || strings.Contains(cleanedNoSuffix, ov) {
			return "", "海外地区"
		}
	}

	return "", ""
}

func isASCIIAlpha(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '\'' || c == ' ') {
			return false
		}
	}
	return true
}

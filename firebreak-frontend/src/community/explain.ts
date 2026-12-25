import { msg, perLocale } from "@/i18n";
import { cweCatalog } from "@/attack-taxonomy";

const intent = perLocale<Record<string, string>>(() => ({
  "CWE-22": msg(
    "请求中的路径特征可能指向允许目录之外的文件。请核对该接口允许访问的文件范围。",
  ),
  "CWE-78": msg(
    "输入中出现系统命令相关特征。请核对业务是否会把该字段交给系统命令处理。",
  ),
  "CWE-89": msg(
    "请求内容疑似尝试改变 SQL 查询语义。请核对该字段的正常取值和数据库查询记录。",
  ),
  "CWE-79": msg(
    "输入呈现可执行脚本特征。请核对页面是否会将该字段作为网页内容显示。",
  ),
}));

export function explanation(cwe?: string) {
  if (!cwe) return "";
  const item = cweCatalog()[cwe];
  return intent()[cwe] || (item ? item.name + " · " + item.description : "");
}

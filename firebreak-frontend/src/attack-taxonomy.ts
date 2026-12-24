export const cweCatalog: Record<string, { name: string; description: string }> =
  {
    "CWE-89": {
      name: "SQL 注入",
      description: "SQL 命令中的特殊元素未被正确处理",
    },
    "CWE-79": {
      name: "跨站脚本",
      description: "网页生成时未正确处理不可信输入",
    },
    "CWE-552": {
      name: "敏感文件或目录暴露",
      description: "原本不应公开的文件或目录可被外部访问",
    },
    "CWE-527": {
      name: "版本控制仓库暴露",
      description: "版本控制仓库对未授权访问者暴露",
    },
    "CWE-799": {
      name: "交互频率控制不当",
      description: "仅凭高频请求不能确认此弱点；需要规则与业务证据",
    },
  };

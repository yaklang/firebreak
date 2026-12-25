import { en } from "./en.ts";
import { locale } from "./locale.ts";
export { locale, perLocale, setLocale } from "./locale.ts";
export type { Locale } from "./locale.ts";

export type Message = keyof typeof en;

// Keys are the original Chinese messages. Only translate UI strings at a
// presentation boundary. Arguments may contain user input and stay verbatim.
export function msg(key: Message, ...values: (string | number)[]): string {
  const translation = locale() === "en" ? en[key] : key;
  const template =
    typeof translation === "string"
      ? translation
      : translation[String(values[0]) === "1" ? 0 : 1];
  if (!values.length) return template;
  return template.replace(/\{(\d+)\}/g, (match, index) =>
    index < values.length ? String(values[index]) : match,
  );
}

// Keep the source message with the error so an open form can change languages
// without submitting again. Values such as uploaded file names stay verbatim.
export class MessageError extends Error {
  readonly key: Message;
  readonly values: (string | number)[];
  constructor(key: Message, ...values: (string | number)[]) {
    super();
    this.key = key;
    this.values = values;
  }
  get message() {
    return msg(this.key, ...this.values);
  }
}

/**
 * UI strings (English and German) on bQuery's reactive i18n: switching the
 * locale updates every bound string.
 */

import { createI18n } from '@bquery/bquery/i18n';

const en = {
  app: { title: 'ferrix chat', skip: 'Skip to messages' },
  login: {
    heading: 'Connect to {network}',
    server: 'Server address',
    nick: 'Nickname',
    account: 'Account',
    password: 'Password',
    useAccount: 'Log in with an account',
    guest: 'Continue as guest',
    connect: 'Connect',
    register: 'Create an account',
    email: 'E-mail (optional)',
    registerButton: 'Register and connect',
    haveAccount: 'I already have an account',
    verifyHeading: 'Check your e-mail',
    verifyText: 'Enter the code we sent to confirm {account}.',
    code: 'Verification code',
    verify: 'Verify',
    remember: 'Remember me on this device',
  },
  state: {
    disconnected: 'Disconnected',
    connecting: 'Connecting…',
    registering: 'Logging in…',
    connected: 'Connected',
    reconnect: 'Reconnect',
  },
  nav: {
    channels: 'Channels',
    direct: 'Direct messages',
    server: 'Server',
    join: 'Join a channel',
    joinPlaceholder: '#channel',
    message: 'Message a user',
    messagePlaceholder: 'nick',
    menu: 'Menu',
    members: 'Members',
    close: 'Close',
    settings: 'Settings',
    logout: 'Log out',
  },
  chat: {
    placeholder: 'Message {target}',
    send: 'Send',
    loadOlder: 'Load older messages',
    noMore: 'Beginning of the conversation',
    typingOne: '{a} is typing…',
    typingTwo: '{a} and {b} are typing…',
    typingMany: 'Several people are typing…',
    reply: 'Reply',
    react: 'React',
    delete: 'Delete',
    deleted: 'Message deleted',
    replyingTo: 'Replying to {nick}',
    cancel: 'Cancel',
    upload: 'Attach a file',
    uploading: 'Uploading…',
    record: 'Record a voice message',
    stopRecording: 'Stop and send',
    part: 'Leave channel',
    closeQuery: 'Close conversation',
    newMessages: 'New messages',
    joined: '{nick} joined',
    parted: '{nick} left',
    quit: '{nick} quit',
    kicked: '{nick} kicked {text}',
    nickChange: '{nick} is now known as {text}',
    topicChange: '{nick} changed the topic to: {text}',
    modeChange: '{nick} set mode {text}',
    away: 'away',
  },
  settings: {
    heading: 'Settings',
    theme: 'Theme',
    themeSystem: 'System',
    themeLight: 'Light',
    themeDark: 'Dark',
    language: 'Language',
    nick: 'Nickname',
    changeNick: 'Change',
    away: 'Away message',
    setAway: 'Set away',
    back: 'I am back',
    notifications: 'Desktop notifications',
    enable: 'Enable',
    showEvents: 'Show joins and parts',
  },
};

const de: typeof en = {
  app: { title: 'ferrix chat', skip: 'Zu den Nachrichten springen' },
  login: {
    heading: 'Mit {network} verbinden',
    server: 'Serveradresse',
    nick: 'Nickname',
    account: 'Konto',
    password: 'Passwort',
    useAccount: 'Mit einem Konto anmelden',
    guest: 'Als Gast fortfahren',
    connect: 'Verbinden',
    register: 'Konto erstellen',
    email: 'E-Mail (optional)',
    registerButton: 'Registrieren und verbinden',
    haveAccount: 'Ich habe bereits ein Konto',
    verifyHeading: 'Bitte E-Mails prüfen',
    verifyText: 'Gib den Code ein, den wir zur Bestätigung von {account} gesendet haben.',
    code: 'Bestätigungscode',
    verify: 'Bestätigen',
    remember: 'Auf diesem Gerät angemeldet bleiben',
  },
  state: {
    disconnected: 'Getrennt',
    connecting: 'Verbinde…',
    registering: 'Melde an…',
    connected: 'Verbunden',
    reconnect: 'Neu verbinden',
  },
  nav: {
    channels: 'Channels',
    direct: 'Direktnachrichten',
    server: 'Server',
    join: 'Channel betreten',
    joinPlaceholder: '#channel',
    message: 'Nachricht an Nutzer',
    messagePlaceholder: 'Nick',
    menu: 'Menü',
    members: 'Mitglieder',
    close: 'Schließen',
    settings: 'Einstellungen',
    logout: 'Abmelden',
  },
  chat: {
    placeholder: 'Nachricht an {target}',
    send: 'Senden',
    loadOlder: 'Ältere Nachrichten laden',
    noMore: 'Beginn der Unterhaltung',
    typingOne: '{a} schreibt…',
    typingTwo: '{a} und {b} schreiben…',
    typingMany: 'Mehrere Personen schreiben…',
    reply: 'Antworten',
    react: 'Reagieren',
    delete: 'Löschen',
    deleted: 'Nachricht gelöscht',
    replyingTo: 'Antwort an {nick}',
    cancel: 'Abbrechen',
    upload: 'Datei anhängen',
    uploading: 'Lade hoch…',
    record: 'Sprachnachricht aufnehmen',
    stopRecording: 'Stoppen und senden',
    part: 'Channel verlassen',
    closeQuery: 'Unterhaltung schließen',
    newMessages: 'Neue Nachrichten',
    joined: '{nick} ist beigetreten',
    parted: '{nick} hat den Channel verlassen',
    quit: '{nick} hat sich abgemeldet',
    kicked: '{nick} hat {text} hinausgeworfen',
    nickChange: '{nick} heißt jetzt {text}',
    topicChange: '{nick} hat das Thema geändert: {text}',
    modeChange: '{nick} setzt Modus {text}',
    away: 'abwesend',
  },
  settings: {
    heading: 'Einstellungen',
    theme: 'Design',
    themeSystem: 'System',
    themeLight: 'Hell',
    themeDark: 'Dunkel',
    language: 'Sprache',
    nick: 'Nickname',
    changeNick: 'Ändern',
    away: 'Abwesenheitsnachricht',
    setAway: 'Abwesend setzen',
    back: 'Ich bin zurück',
    notifications: 'Desktop-Benachrichtigungen',
    enable: 'Aktivieren',
    showEvents: 'Betreten und Verlassen anzeigen',
  },
};

export const LOCALES = { en: 'English', de: 'Deutsch' } as const;
export type Locale = keyof typeof LOCALES;

function initialLocale(): Locale {
  try {
    const saved = localStorage.getItem('ferrix.locale');
    if (saved && saved in LOCALES) return saved as Locale;
  } catch {
    /* no storage */
  }
  const nav = typeof navigator !== 'undefined' ? navigator.language.slice(0, 2) : 'en';
  return nav in LOCALES ? (nav as Locale) : 'en';
}

export const i18n = createI18n({ locale: initialLocale(), messages: { en, de }, fallbackLocale: 'en' });
export const t = i18n.t;

export function setLocale(locale: Locale): void {
  i18n.$locale.value = locale;
  document.documentElement.lang = locale;
  try {
    localStorage.setItem('ferrix.locale', locale);
  } catch {
    /* no storage */
  }
}

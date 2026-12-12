/**
 * The emoji the picker offers, by category: "emoji|English name|German name".
 * A curated set kept in the bundle (no emoji package, no network): any
 * other emoji can still be typed or pasted.
 */

export type EmojiCategory = 'smileys' | 'people' | 'nature' | 'food' | 'activities' | 'travel' | 'objects' | 'symbols';

export interface Emoji {
  char: string;
  en: string;
  de: string;
}

const RAW: Record<EmojiCategory, string[]> = {
  smileys: [
    '😀|grinning face|grinsendes Gesicht', '😃|grinning face with big eyes|grinsend mit großen Augen', '😄|grinning face with smiling eyes|grinsend mit lachenden Augen',
    '😁|beaming face|strahlendes Gesicht', '😆|grinning squinting face|grinsend mit zugekniffenen Augen', '😅|grinning face with sweat|grinsend mit Schweißtropfen',
    '🤣|rolling on the floor laughing|vor Lachen auf dem Boden rollen', '😂|face with tears of joy|Tränen lachen', '🙂|slightly smiling face|leicht lächelnd',
    '🙃|upside-down face|umgedrehtes Gesicht', '😉|winking face|zwinkern', '😊|smiling face with smiling eyes|lächeln errötet',
    '😇|smiling face with halo|Heiligenschein Engel', '🥰|smiling face with hearts|verliebt Herzen', '😍|heart eyes|Herzaugen',
    '🤩|star-struck|Sternenaugen begeistert', '😘|face blowing a kiss|Kuss zuwerfen', '😋|face savoring food|lecker',
    '😛|face with tongue|Zunge herausstrecken', '😜|winking face with tongue|zwinkern mit Zunge', '🤪|zany face|verrückt albern',
    '🤑|money-mouth face|Geld Gesicht', '🤗|hugging face|Umarmung', '🤭|face with hand over mouth|Hand vor dem Mund kichern',
    '🤫|shushing face|psst leise', '🤔|thinking face|nachdenken überlegen', '🤐|zipper-mouth face|Reißverschlussmund',
    '🤨|face with raised eyebrow|hochgezogene Augenbraue skeptisch', '😐|neutral face|neutral', '😑|expressionless face|ausdruckslos',
    '😶|face without mouth|sprachlos', '😏|smirking face|süffisant grinsen', '😒|unamused face|genervt',
    '🙄|face with rolling eyes|Augen verdrehen', '😬|grimacing face|Grimasse', '😌|relieved face|erleichtert',
    '😔|pensive face|nachdenklich traurig', '😪|sleepy face|schläfrig', '😴|sleeping face|schlafen',
    '😷|face with medical mask|Maske krank', '🤒|face with thermometer|Fieber krank', '🤢|nauseated face|übel',
    '🤮|face vomiting|kotzen', '🥵|hot face|heiß schwitzen', '🥶|cold face|kalt frieren',
    '😵|dizzy face|schwindelig', '🤯|exploding head|explodierender Kopf umgehauen', '🤠|cowboy hat face|Cowboy',
    '🥳|partying face|Party feiern', '😎|smiling face with sunglasses|cool Sonnenbrille', '🤓|nerd face|Nerd Streber',
    '🧐|face with monocle|Monokel prüfen', '😕|confused face|verwirrt', '😟|worried face|besorgt',
    '🙁|slightly frowning face|leicht traurig', '😮|face with open mouth|staunen überrascht', '😲|astonished face|erstaunt',
    '😳|flushed face|errötet verlegen', '🥺|pleading face|bittend', '😦|frowning face with open mouth|bestürzt',
    '😨|fearful face|ängstlich', '😰|anxious face with sweat|besorgt mit Schweiß', '😢|crying face|weinen traurig',
    '😭|loudly crying face|heulen', '😱|face screaming in fear|schreien Angst', '😖|confounded face|verwirrt gequält',
    '😩|weary face|erschöpft', '😫|tired face|müde', '🥱|yawning face|gähnen',
    '😤|face with steam from nose|schnauben triumph', '😡|pouting face|wütend', '😠|angry face|verärgert',
    '🤬|face with symbols on mouth|fluchen', '😈|smiling face with horns|Teufel grinsend', '💀|skull|Totenkopf',
    '💩|pile of poo|Kackhaufen', '🤡|clown face|Clown', '👻|ghost|Geist Gespenst',
    '👽|alien|Außerirdischer', '🤖|robot|Roboter', '😺|grinning cat|grinsende Katze',
    '🙈|see-no-evil monkey|nichts sehen Affe', '🙉|hear-no-evil monkey|nichts hören Affe', '🙊|speak-no-evil monkey|nichts sagen Affe',
  ],
  people: [
    '👋|waving hand|winken Hallo', '🤚|raised back of hand|erhobene Hand', '✋|raised hand|Hand heben stopp',
    '🖖|vulcan salute|vulkanischer Gruß', '👌|OK hand|okay', '🤌|pinched fingers|zusammengedrückte Finger',
    '✌️|victory hand|Victory Peace', '🤞|crossed fingers|Daumen drücken', '🤟|love-you gesture|ich liebe dich Geste',
    '🤘|sign of the horns|Rock Hörner', '🤙|call me hand|ruf mich an', '👈|backhand index pointing left|links zeigen',
    '👉|backhand index pointing right|rechts zeigen', '👆|backhand index pointing up|nach oben zeigen', '👇|backhand index pointing down|nach unten zeigen',
    '☝️|index pointing up|Zeigefinger oben', '👍|thumbs up|Daumen hoch gut', '👎|thumbs down|Daumen runter schlecht',
    '✊|raised fist|erhobene Faust', '👊|oncoming fist|Faust', '👏|clapping hands|klatschen Applaus',
    '🙌|raising hands|Hände hoch Hurra', '👐|open hands|offene Hände', '🤲|palms up together|Handflächen nach oben',
    '🤝|handshake|Handschlag', '🙏|folded hands|bitte danke beten', '✍️|writing hand|schreiben',
    '💪|flexed biceps|Bizeps stark', '🧠|brain|Gehirn', '👀|eyes|Augen schauen',
    '👁️|eye|Auge', '👅|tongue|Zunge', '👄|mouth|Mund',
    '👶|baby|Baby', '🧒|child|Kind', '🧑|person|Person',
    '👩|woman|Frau', '👨|man|Mann', '🧓|older person|ältere Person',
    '🧑‍💻|technologist|Programmierer Entwickler', '🧑‍🚀|astronaut|Astronaut', '🧙|mage|Zauberer',
    '🥷|ninja|Ninja', '🦸|superhero|Superheld', '🤷|person shrugging|Schulterzucken',
    '🤦|person facepalming|Facepalm', '🙋|person raising hand|Hand heben melden', '🙇|person bowing|verbeugen',
    '💃|woman dancing|tanzen', '🕺|man dancing|tanzen Mann', '🏃|person running|rennen laufen',
  ],
  nature: [
    '🐶|dog face|Hund', '🐱|cat face|Katze', '🐭|mouse face|Maus',
    '🐹|hamster|Hamster', '🐰|rabbit face|Hase Kaninchen', '🦊|fox|Fuchs',
    '🐻|bear|Bär', '🐼|panda|Panda', '🐨|koala|Koala',
    '🐯|tiger face|Tiger', '🦁|lion|Löwe', '🐮|cow face|Kuh',
    '🐷|pig face|Schwein', '🐸|frog|Frosch', '🐵|monkey face|Affe',
    '🐔|chicken|Huhn', '🐧|penguin|Pinguin', '🐦|bird|Vogel',
    '🦆|duck|Ente', '🦉|owl|Eule', '🐺|wolf|Wolf',
    '🐴|horse face|Pferd', '🦄|unicorn|Einhorn', '🐝|honeybee|Biene',
    '🐛|bug|Käfer Raupe Bug', '🦋|butterfly|Schmetterling', '🐌|snail|Schnecke',
    '🐞|lady beetle|Marienkäfer', '🐢|turtle|Schildkröte', '🐍|snake|Schlange',
    '🦀|crab|Krabbe Rust', '🐙|octopus|Oktopus Krake', '🐬|dolphin|Delfin',
    '🐳|spouting whale|Wal', '🦈|shark|Hai', '🐘|elephant|Elefant',
    '🌵|cactus|Kaktus', '🌲|evergreen tree|Nadelbaum Tanne', '🌳|deciduous tree|Laubbaum',
    '🌴|palm tree|Palme', '🌱|seedling|Keimling', '🍀|four leaf clover|Kleeblatt Glück',
    '🍁|maple leaf|Ahornblatt', '🍂|fallen leaf|Herbstlaub', '🌷|tulip|Tulpe',
    '🌹|rose|Rose', '🌻|sunflower|Sonnenblume', '🌸|cherry blossom|Kirschblüte',
    '🌞|sun with face|Sonne', '🌙|crescent moon|Mond', '⭐|star|Stern',
    '🌈|rainbow|Regenbogen', '☀️|sun|Sonne sonnig', '⛅|sun behind cloud|bewölkt',
    '🌧️|cloud with rain|Regen', '⛈️|cloud with lightning and rain|Gewitter', '❄️|snowflake|Schneeflocke',
    '☃️|snowman|Schneemann', '🔥|fire|Feuer heiß', '💧|droplet|Tropfen',
    '🌊|water wave|Welle', '🌍|globe Europe-Africa|Erde Welt',
  ],
  food: [
    '🍏|green apple|grüner Apfel', '🍎|red apple|roter Apfel', '🍐|pear|Birne',
    '🍊|tangerine|Mandarine Orange', '🍋|lemon|Zitrone', '🍌|banana|Banane',
    '🍉|watermelon|Wassermelone', '🍇|grapes|Trauben', '🍓|strawberry|Erdbeere',
    '🍒|cherries|Kirschen', '🍑|peach|Pfirsich', '🥭|mango|Mango',
    '🍍|pineapple|Ananas', '🥥|coconut|Kokosnuss', '🥝|kiwi fruit|Kiwi',
    '🍅|tomato|Tomate', '🥑|avocado|Avocado', '🥦|broccoli|Brokkoli',
    '🥕|carrot|Karotte Möhre', '🌽|ear of corn|Mais', '🌶️|hot pepper|Chili scharf',
    '🥔|potato|Kartoffel', '🥐|croissant|Croissant', '🥖|baguette bread|Baguette',
    '🥨|pretzel|Brezel', '🧀|cheese wedge|Käse', '🥚|egg|Ei',
    '🍳|cooking|Spiegelei braten', '🥓|bacon|Speck', '🍔|hamburger|Hamburger Burger',
    '🍟|french fries|Pommes', '🍕|pizza|Pizza', '🌭|hot dog|Hotdog',
    '🥪|sandwich|Sandwich', '🌮|taco|Taco', '🌯|burrito|Burrito',
    '🍝|spaghetti|Spaghetti Nudeln', '🍜|steaming bowl|Ramen Nudelsuppe', '🍣|sushi|Sushi',
    '🍦|soft ice cream|Softeis', '🍩|doughnut|Donut', '🍪|cookie|Keks',
    '🎂|birthday cake|Geburtstagskuchen Torte', '🍰|shortcake|Kuchen', '🍫|chocolate bar|Schokolade',
    '🍬|candy|Bonbon Süßigkeit', '🍿|popcorn|Popcorn', '☕|hot beverage|Kaffee Tee',
    '🍵|teacup without handle|Tee', '🧋|bubble tea|Bubble Tea', '🥤|cup with straw|Becher Strohhalm',
    '🍺|beer mug|Bier', '🍻|clinking beer mugs|Prost Bier', '🥂|clinking glasses|anstoßen Sekt',
    '🍷|wine glass|Wein', '🍸|cocktail glass|Cocktail', '🧉|mate|Mate',
  ],
  activities: [
    '⚽|soccer ball|Fußball', '🏀|basketball|Basketball', '🏈|american football|Football',
    '⚾|baseball|Baseball', '🎾|tennis|Tennis', '🏐|volleyball|Volleyball',
    '🏓|ping pong|Tischtennis', '🏸|badminton|Badminton', '🥊|boxing glove|Boxhandschuh',
    '⛳|flag in hole|Golf', '🎣|fishing pole|Angeln', '🎿|skis|Ski',
    '⛸️|ice skate|Schlittschuh', '🚴|person biking|Radfahren', '🏆|trophy|Pokal',
    '🥇|1st place medal|Goldmedaille erster Platz', '🥈|2nd place medal|Silbermedaille', '🥉|3rd place medal|Bronzemedaille',
    '🏅|sports medal|Medaille', '🎉|party popper|Party Konfetti feiern', '🎊|confetti ball|Konfettiball',
    '🎈|balloon|Luftballon', '🎁|wrapped gift|Geschenk', '🎄|Christmas tree|Weihnachtsbaum',
    '🎃|jack-o-lantern|Kürbis Halloween', '🎆|fireworks|Feuerwerk', '✨|sparkles|Funkeln Glitzer',
    '🎮|video game|Videospiel Controller', '🕹️|joystick|Joystick', '🎲|game die|Würfel',
    '♟️|chess pawn|Schach Bauer', '🧩|puzzle piece|Puzzleteil', '🎯|direct hit|Volltreffer Ziel',
    '🎨|artist palette|Malerpalette Kunst', '🎬|clapper board|Filmklappe', '🎤|microphone|Mikrofon',
    '🎧|headphone|Kopfhörer', '🎵|musical note|Musiknote', '🎶|musical notes|Musik',
    '🎸|guitar|Gitarre', '🎹|musical keyboard|Klavier Keyboard', '🥁|drum|Trommel',
  ],
  travel: [
    '🚗|automobile|Auto', '🚕|taxi|Taxi', '🚌|bus|Bus',
    '🚑|ambulance|Krankenwagen', '🚒|fire engine|Feuerwehrauto', '🚓|police car|Polizeiauto',
    '🚲|bicycle|Fahrrad', '🛴|kick scooter|Tretroller', '🏍️|motorcycle|Motorrad',
    '🚂|locomotive|Lokomotive Zug', '🚆|train|Zug Bahn', '🚇|metro|U-Bahn',
    '✈️|airplane|Flugzeug', '🚀|rocket|Rakete', '🛸|flying saucer|UFO',
    '🚁|helicopter|Hubschrauber', '⛵|sailboat|Segelboot', '🚢|ship|Schiff',
    '⚓|anchor|Anker', '🚧|construction|Baustelle', '⛽|fuel pump|Tankstelle',
    '🗺️|world map|Weltkarte', '🧭|compass|Kompass', '🏔️|snow-capped mountain|Berg',
    '🏖️|beach with umbrella|Strand', '🏝️|desert island|Insel', '🏕️|camping|Camping Zelt',
    '🏠|house|Haus', '🏢|office building|Bürogebäude', '🏰|castle|Schloss Burg',
    '🗼|Tokyo tower|Turm', '🗽|Statue of Liberty|Freiheitsstatue', '🌃|night with stars|Nacht Stadt',
    '🌅|sunrise|Sonnenaufgang', '🌄|sunrise over mountains|Sonnenaufgang Berge', '🎡|ferris wheel|Riesenrad',
  ],
  objects: [
    '⌚|watch|Uhr', '📱|mobile phone|Handy Smartphone', '💻|laptop|Laptop',
    '⌨️|keyboard|Tastatur', '🖥️|desktop computer|Computer', '🖱️|computer mouse|Maus',
    '💾|floppy disk|Diskette speichern', '💿|optical disk|CD', '📷|camera|Kamera',
    '🎥|movie camera|Filmkamera', '📺|television|Fernseher', '📻|radio|Radio',
    '⏰|alarm clock|Wecker', '⌛|hourglass done|Sanduhr', '🔋|battery|Batterie',
    '🔌|electric plug|Stecker', '💡|light bulb|Glühbirne Idee', '🔦|flashlight|Taschenlampe',
    '🕯️|candle|Kerze', '💸|money with wings|Geld weg', '💰|money bag|Geldsack',
    '💳|credit card|Kreditkarte', '💎|gem stone|Edelstein Diamant', '🔧|wrench|Schraubenschlüssel',
    '🔨|hammer|Hammer', '🛠️|hammer and wrench|Werkzeug', '⚙️|gear|Zahnrad',
    '🔩|nut and bolt|Schraube Mutter', '🧰|toolbox|Werkzeugkasten', '🧲|magnet|Magnet',
    '🔬|microscope|Mikroskop', '🔭|telescope|Teleskop', '💊|pill|Pille Tablette',
    '🔑|key|Schlüssel', '🔒|locked|Schloss verschlossen', '🔓|unlocked|offen entsperrt',
    '🛡️|shield|Schild', '📦|package|Paket', '📫|mailbox|Briefkasten',
    '✉️|envelope|Brief Umschlag', '📝|memo|Notiz', '📅|calendar|Kalender',
    '📌|pushpin|Pinnnadel', '📎|paperclip|Büroklammer', '✂️|scissors|Schere',
    '🗑️|wastebasket|Mülleimer', '📚|books|Bücher', '📖|open book|Buch lesen',
    '🔔|bell|Glocke', '📣|megaphone|Megafon', '🎙️|studio microphone|Studiomikrofon',
  ],
  symbols: [
    '❤️|red heart|rotes Herz Liebe', '🧡|orange heart|oranges Herz', '💛|yellow heart|gelbes Herz',
    '💚|green heart|grünes Herz', '💙|blue heart|blaues Herz', '💜|purple heart|lila Herz',
    '🖤|black heart|schwarzes Herz', '🤍|white heart|weißes Herz', '💔|broken heart|gebrochenes Herz',
    '💕|two hearts|zwei Herzen', '💖|sparkling heart|funkelndes Herz', '💯|hundred points|hundert Punkte',
    '💢|anger symbol|Ärger', '💥|collision|Knall Explosion', '💫|dizzy|Sternchen',
    '💬|speech balloon|Sprechblase', '💭|thought balloon|Gedankenblase', '💤|zzz|schlafen Zzz',
    '✅|check mark button|Haken erledigt', '☑️|check box with check|Kontrollkästchen', '✔️|check mark|Häkchen',
    '❌|cross mark|Kreuz falsch', '❎|cross mark button|Kreuz Taste', '➕|plus|plus',
    '➖|minus|minus', '❓|question mark|Fragezeichen', '❗|exclamation mark|Ausrufezeichen',
    '‼️|double exclamation mark|doppeltes Ausrufezeichen', '⚠️|warning|Warnung', '🚫|prohibited|verboten',
    '⛔|no entry|Zutritt verboten', '♻️|recycling symbol|Recycling', '🔞|no one under eighteen|ab 18',
    '🆗|OK button|OK', '🆕|NEW button|neu', '🆒|COOL button|cool',
    '🆘|SOS button|SOS Hilfe', 'ℹ️|information|Information', '🔴|red circle|roter Kreis',
    '🟢|green circle|grüner Kreis', '🔵|blue circle|blauer Kreis', '⚫|black circle|schwarzer Kreis',
    '➡️|right arrow|Pfeil rechts', '⬅️|left arrow|Pfeil links', '⬆️|up arrow|Pfeil hoch',
    '⬇️|down arrow|Pfeil runter', '🔄|counterclockwise arrows|neu laden', '🔁|repeat button|wiederholen',
    '🏳️‍🌈|rainbow flag|Regenbogenflagge', '🏴‍☠️|pirate flag|Piratenflagge', '🏁|chequered flag|Zielflagge',
    '🇩🇪|flag Germany|Flagge Deutschland', '🇦🇹|flag Austria|Flagge Österreich', '🇨🇭|flag Switzerland|Flagge Schweiz',
    '🇪🇺|flag European Union|Flagge EU', '🇬🇧|flag United Kingdom|Flagge Vereinigtes Königreich', '🇺🇸|flag United States|Flagge USA',
  ],
};

export const CATEGORIES = Object.keys(RAW) as EmojiCategory[];

/** A representative emoji per category, for the tab bar. */
export const CATEGORY_ICON: Record<EmojiCategory, string> = {
  smileys: '😀',
  people: '👋',
  nature: '🐶',
  food: '🍕',
  activities: '🎉',
  travel: '🚀',
  objects: '💡',
  symbols: '❤️',
};

export const EMOJI: Record<EmojiCategory, Emoji[]> = Object.fromEntries(
  CATEGORIES.map((cat) => [
    cat,
    RAW[cat].map((entry) => {
      const [char = '', en = '', de = ''] = entry.split('|');
      return { char, en, de };
    }),
  ]),
) as Record<EmojiCategory, Emoji[]>;

const ALL: Emoji[] = CATEGORIES.flatMap((cat) => EMOJI[cat]);

/** Look up an emoji's entry (null for ones outside the set). */
export function emojiInfo(char: string): Emoji | null {
  return ALL.find((e) => e.char === char) ?? null;
}

/** Emoji whose English or German name contains every word of `query`. */
export function searchEmoji(query: string, limit = 64): Emoji[] {
  const words = query.toLocaleLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return [];
  const out: Emoji[] = [];
  for (const e of ALL) {
    const hay = `${e.en} ${e.de}`.toLocaleLowerCase();
    if (words.every((w) => hay.includes(w))) out.push(e);
    if (out.length >= limit) break;
  }
  return out;
}

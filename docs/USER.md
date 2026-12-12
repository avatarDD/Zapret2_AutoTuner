# Zapret2 AutoTuner — руководство пользователя

*English version below.*

## Установка

- **Windows 10/11 x64:** `ZapretAutoTuner-<версия>-win-x64-setup.exe` или
  portable-архив `…-portable.zip` (распаковать и запустить `ZapretAutoTuner.exe`).
- **Linux x64 и arm64:** `.deb` (Debian, Ubuntu), `.rpm` (Fedora, openSUSE)
  или `.tar.gz`. Нужны nftables (или iptables) и polkit (`pkexec`). AppImage
  нет: агент с правами root не может запуститься из её FUSE-образа.

Файлы можно сверить с `SHA256SUMS.txt` из релиза. Движки внутри —
официальные сборки без изменений: zapret2 из релиза bol-van/zapret2 и
geneva_c из релиза avatarDD/geneva_c (с WinDivert из релиза его автора).

**Права администратора и portable-архивы.** Агент запускает движок с правами
администратора (root). Безопаснее всего установщик, `.deb` или `.rpm`: они кладут
программу в каталог, который могут менять только администраторы. Portable-архив
(`.zip`, `.tar.gz`) распакуйте в такую же папку (например, `C:\Program Files\…`
или `/opt/…` с владельцем root), а не в «Загрузки» или домашний каталог. Если папка
движка доступна на запись обычному пользователю, агент запускает движок только из
своей защищённой копии, сверенной с `bundle.json`, и отказывает при расхождении,
но сам файл агента так защитить нельзя: подменённый агент получит права при
следующем запуске.

## Как пользоваться

Меню разделено на три части: **«Автоматически»** (главный режим, подходит
почти всем), **«Вручную · geneva»** и **«Вручную · zapret2»** (свой подбор под
конкретный сайт или роутер) и **«Сервис»**. У разделов и важных настроек есть
кнопка «?» — короткая подсказка с примером. Метка у пункта меню говорит, с
каким движком он работает (**geneva** или **zapret2**), а зелёная точка — что
там сейчас что-то запущено. Ctrl+1…9 открывают разделы по порядку.

**Строка состояния** внизу окна показывает, что работает прямо сейчас, на
какой бы странице вы ни были: авто-обход и обход geneva, подбор geneva,
защита zapret2, подбор zapret2 с процентом, проверка блокировок, работа
MCP-клиента и агент с правами. Нажмите на пункт — откроется его страница.
**«Остановить всё»** (после подтверждения со списком) останавливает подборы,
обход и защиту обоих движков; обход geneva и «Авто» при этом выключаются и
сами при следующем запуске не включатся. Если «Не готово» — программе
чего-то не хватает, ссылка ведёт в «Состояние».

**Состояние** (раздел «Сервис») проверяет без прав администратора, всё ли на
месте: zapret2 и geneva (файлы совпадают с официальным релизом), встроенный
браузер для проверки (ваши браузеры не используются), агент с правами, на
Linux — nft и pkexec, настройки роутера и папку данных (кнопка «Открыть папку
данных»). Проверка идёт и при запуске программы, поэтому нехватка движка
видна сразу, а не после «Начать».

### Авто-обход (главный режим)

Программа открывается на странице «Авто-обход». Включите переключатель — и
больше ничего настраивать не нужно. Один раз появится запрос прав
администратора.

![Авто-обход](img/auto.png)

Программа сама следит за всем трафиком ПК: сайтами (TCP и QUIC), DNS,
WireGuard, OpenVPN, DHT торрентов и любыми другими протоколами. Если
соединения с каким-то сервисом рвутся так, как это делает DPI, программа
сначала проверяет его без обхода: обход ищется, только если сервис
действительно заблокирован. Потом она пробует готовые стратегии: сначала
те, что уже работают для других сервисов, и стартовый набор (проверенные
стратегии для YouTube, Discord, X, Google и других сайтов — первые сайты
обычно открываются за минуту-две), и только если они не помогают, запускает
генетический подбор geneva. Если два подбора подряд ничего не нашли,
следующий идёт шире: больше стратегий из библиотеки, вдвое большая
популяция и подмена не только TCP, но и IP-заголовков.

Найденная стратегия применяется только к трафику этого сервиса (его адресам
и портам, а для торрента — его локальному порту), остальной трафик через
geneva не идёт. Если обход перестал работать или ослаб, стратегия подбирается
заново. «Ослаб» — это когда не меньше половины соединений сервиса снова не
проходят (даже если часть проходит), когда детектор geneva видит на нём
замедление или замирание, или когда не прошла плановая проверка: сервис,
которым вы пользуетесь, раз в полчаса проверяется с обходом так же, как по
кнопке «Проверить сейчас». Важный сервис (с пометкой «важно») полчаса не ждёт:
как только с обходом у него набирается несколько неудачных соединений, он
проверяется сразу (не чаще раза в 5 минут) и раньше неважных, а если обход
действительно ослаб, его подбор прерывает подбор неважных сервисов. В строке
работающего сервиса видно, сколько соединений с обходом не прошло после
последней проверки. Стратегию заменяют, только если проверка с обходом
подтвердила проблему (после плановой — ещё одна); закреплённую — никогда.
С галочкой «Итоговая проверка в браузере» (включена по умолчанию) стратегия
для сайта применяется, только если сайт с ней открылся и во встроенном
браузере программы; не открылся — пробуется следующая. Проверяется не только
сам сайт, но и связанные ресурсы его семейства: на время проверки YouTube
стратегия по имени (geneva_c 2.0) действует и на googlevideo.com, ytimg.com и
т. п., и они тоже должны загрузиться. Прочие ресурсы страницы, которые не
грузятся, записываются в журнал: у них своя блокировка, и «Авто» займётся ими
отдельно.
Если заблокирован сам адрес (соединение не устанавливается вовсе),
программа так и пишет: здесь поможет только туннель.

Блокировкой считается и замедление: если страница грузится, но ровно и
медленно (шейпер, например видео YouTube на 50–100 КБ/с), или загрузка
обрывается на 16 КБ, стратегия засчитывается, только если с ней загрузка
идёт быстрее полки (в 3 раза, но не больше половины скорости канала) и
доходит до конца. С geneva_c 2.0 рядом с обходом работает её детектор: он
видит весь трафик и замечает такую полку и замирание раньше, а скорость
канала, которую он меряет, нужна для этой проверки.

- **«Работающие стратегии».** Одна стратегия часто подходит многим сайтам,
  поэтому они объединяются в группы: одна строка — одна стратегия и все её
  сервисы. Новые сервисы сначала пробуют стратегии этих групп.
- **«Сервисы».** Состояние каждого сервиса с проблемой. Кнопка «⋯» у
  строки: «Проверить сейчас» (проверка вне очереди), «Важно» / «Важность — по
  умолчанию» / «Не важно», «Закрепить стратегию» (обход не снимается при единичных ошибках, а
  программа не ищет ему замену), «Проверить свою стратегию…» (строка Geneva
  проверяется на трафике сервиса и, если работает, применяется и
  закрепляется), «Не подбирать для этого сервиса» (сайт попадает в список
  «Не подбирать») и «Сбросить». Строки не прыгают, пока идёт подбор: сервис
  остаётся на своём месте, меняются только его тексты; порядок обновляется,
  когда вы открываете страницу или меняете фильтр. Поле над списком
  фильтрует его по имени, адресу или протоколу.
- **Важность.** Первыми проверяются и подбираются важные сервисы: известные
  (YouTube, Discord, Telegram, WhatsApp, Instagram, X) и ваш список
  «Важно»; их подбор прерывает подбор для менее важного. Сайты идут
  раньше серверов, а торрент-пиры и список «Не важно» — в фоне (через
  30 минут ожидания они всё же поднимаются в очереди).
- **«Важные сервисы и исключения».** Списки «Важно», «Не важно», «Не
  подбирать» и «Не трогать», по одной записи на строку. В первые три можно
  писать домен (с поддоменами), зону (`*.ru` или `.ru`), маску (`*google*`,
  `?` — один символ), адрес, подсеть или сеть провайдера по номеру AS
  (`AS12389`): её адреса программа берёт из RIPEstat при сохранении (уходит
  только номер AS) и обновляет раз в неделю. «Не подбирать» — для чего обход
  не ищется вообще: такие сервисы не появляются в списке проблем, а уже
  найденная и применённая стратегия остаётся. «Не трогать» (сервер VPN
  или прокси, игра, банк) не трогает ни «Авто», ни ручной обход geneva; в
  нём только домены, адреса и подсети.
- **Ложные блокировки.** Сайт считается заблокированным, только если
  проверка без обхода не прошла дважды подряд. Сайт с сертификатом от
  корня Минцифры (у многих .ru, в системе его обычно нет) и с правильным
  именем блокировкой и подменой не считается: ни в «Авто», ни в ручном
  подборе, ни в мастере. Это касается только российских сайтов (.ru, .рф,
  .su): на зарубежном сайте такой сертификат считается подменой. Программа проверяет саму цепочку по
  встроенному корню Минцифры (взят с gosuslugi.ru/crt), а не только название
  издателя, поэтому подделка с таким названием не пройдёт. Если подбор начинается
  позже чем через 5 минут после проверки (повтор через несколько часов,
  после перезапуска, сломавшийся обход), сайт сначала проверяется без
  обхода ещё раз, и открывающийся сайт не подбирается.
- **По имени (geneva_c 2.0).** Найденная для сайта стратегия применяется
  ещё и по имени сайта: новые адреса CDN работают сразу, без нового
  подбора, а сервисы из нескольких доменов (YouTube — это и
  googlevideo.com, и ytimg.com) получают её целиком. В подборе участвуют
  и методы zapret2 (xsplit, xdisorder, xfake, xtlsrec). Флажок «Применять
  стратегии сайтов и по имени» в том же блоке выключает это.
- **«Потоков подбора».** Сколько стратегий проверяется одновременно (1–32,
  по умолчанию 32 — максимум).
  Больше потоков — быстрее подбор, но больше соединений к сайту. Нужна
  geneva_c 1.2 или новее; со старой версией подбор идёт в один поток, и
  программа об этом пишет.
- **Как делить потоки.** «Делить между сервисами» (по умолчанию): до 4
  сервисов подбираются одновременно, потоки делятся между ними (8 потоков —
  до 4 сервисов по 2 потока, 4 потока — до 4 сервисов по одному).
  «Все потоки — на один сервис»: заблокированные сервисы подбираются по
  очереди, каждый быстрее.
  Сервисы на общих адресах (один CDN) и один сайт по TCP и QUIC всё равно
  подбираются по очереди: проба одного иначе мешала бы другому. Важный
  сервис прерывает подбор наименее важного, когда заняты все места или
  когда тот подбирается на тех же адресах. Каждому подбору достаётся
  равная доля потоков, поэтому вместе они не используют больше, чем
  задано. Пока работает много стратегий (настройка «Стратегий
  одновременно», по умолчанию 64 — максимум), сервисов
  одновременно подбирается меньше: проба каждого занимает свою группу.
  Под настройкой тогда написано, сколько подборов идёт сейчас, а также
  сколько сервисов ждут подбора; если ждать некому, там так и написано:
  у остальных обход уже работает. Если разных работающих стратегий больше,
  чем задано в «Стратегий одновременно», самые редкие не применяются, и
  страница об этом предупреждает: тогда поднимите это число. Такие
  стратегии не считаются сломавшимися, пока им не найдётся место.
  С geneva_c 2.0.2 и новее это ограничение не действует: все работающие
  стратегии живут как профили одного процесса geneva (до 200), и пробные
  стратегии — тоже, поэтому подборам всегда хватает места.
- **«Потоков движка».** Сколько очередей NFQUEUE читает процесс-движок,
  в котором с geneva_c 2.0.2 живут все работающие стратегии как профили.
  Только Linux; на Windows процесс всегда однопоточный. По умолчанию 64 —
  максимум. Смена числа перезапускает движок на следующем применении —
  на минуту прервутся и пробные стратегии. Кнопка «Авто» рядом подставляет
  совет — по числу ядер и свободной памяти (на поток около 4 МБ, 24 МБ
  остаётся в резерве); подставленное число сохраняется как при обычной
  правке поля.
- **«Кулдаун повторного подбора».** Включено (по умолчанию): сервис, для
  которого подбор не нашёл обхода, ждёт перед повтором всё дольше — час,
  затем вдвое дольше, до суток. Выключено: каждый такой сервис пробуется
  заново каждые 15 минут. Важные сервисы (список «Важные» и известные
  сайты) не ждут нарастающей паузы в любом случае: их пауза 30 минут, а
  сам подбор глубже — 25 поколений на первой попытке и +10 за
  продолжение вместо 10 и +5 у остальных. Галка действует сразу.

  Как это видно на странице. Подбор сервиса идёт в два этапа. Сначала
  известные стратегии пробуются на трафике самого сервиса строго по одной
  (строка «пробую известные стратегии по одной: 3 из 12 · …»): каждую надо
  включить и проверить, параллельно этого не сделать, поэтому потоки на
  этом этапе не заняты. Потом идёт перебор geneva, и строка сервиса
  показывает «подбор geneva: поколение … · проверяется сейчас N из M
  потоков». Страница ручного подбора geneva показывает свой подбор, а под
  ним — все подборы «Авто», которые идут одновременно.
- **«Обмен стратегиями».** «Экспорт в файл…» сохраняет рабочие стратегии с
  именами сервисов (домен или протокол, ваши адреса в файл не попадают).
  Формат тот же, что у zapret-gui (`zapret-gui/geneva-strategies`, JSON),
  поэтому файл открывается и в zapret-gui на роутере. «Импорт из файла…»
  принимает такой же файл или простой текст — одна стратегия на строку.
  Импортированные стратегии добавляются рядом с вашими: рабочие не
  затираются, а новые проверяются (`geneva check`) и пробуются на вашем
  трафике так же, как стартовый набор. Стратегии с методами zapret2
  (`xfake`, `xsplit`… geneva_c 2.0) называют фейки zapret2 одинаково в обеих
  программах — `z2_<имя файла>` из `files/fake`, — поэтому найденное на ПК
  работает и в zapret-gui с geneva_c 2.0, и наоборот. Стратегия, которой
  нужен фейк, отсутствующий в вашей версии zapret2, сохраняется, но не
  пробуется.

Режим остаётся включённым после перезапуска. Окно можно свернуть в трей
(значок у часов): обход работает, пока программа запущена, а «Закрыть» в меню
значка закрывает программу и снимает обход. На Windows для применения
найденных стратегий нужна geneva_c 1.1 или новее.

### Вручную

1. **Проверка блокировок → «Проверить блокировки».** Программа проверит популярные сайты и
   покажет светофор: зелёный — работает, жёлтый — частично, красный — блок.
2. **Подбор zapret2.** Впишите сайты (или нажмите готовый набор:
   YouTube, Discord, Telegram, Instagram) и нажмите «Начать». Программа
   определит тип блокировки, переберёт стратегии и проверит найденное полной
   загрузкой. Видно этап, процент, прошедшее и оставшееся время. Подбор
   можно остановить в любой момент («Остановить» берёт лучшее найденное) или
   поставить на паузу: текущая проба доработает, и движок остановится.
   Проверенное сохраняется по ходу, поэтому после паузы, закрытия программы
   или перезагрузки компьютера на первом шаге будет кнопка «Продолжить
   подбор»: уже проверенные стратегии заново не запускаются.
   Найденное перепроверяется в конце: пять полных загрузок (одна случайная
   неудача допускается) и, с галочкой браузера, открытие страницы. Если
   странице нужны другие домены (CDN, картинки), программа назовёт их:
   добавьте их отдельными целями, стратегия для основного сайта при этом
   сохраняется.
3. **«Где включить».** Найденная стратегия сама по себе нигде не работает:
   программа хранит её у себя (файл `current-solution.json` в папке данных,
   переживает перезапуск, в «Проверке блокировок» есть кнопка «Где включить…»). Дальше
   выберите одно место, на каждой карточке написано, куда попадёт стратегия
   и как она включается:
   - **Этот компьютер.** «Включить на этом компьютере» запускает встроенный
     zapret2 и открывает «Защиту zapret2»; обход работает, пока открыт AutoTuner.
     В Windows есть «Установить как службу Windows» (служба `zt_winws2`
     работает и без AutoTuner, с загрузки) и «Удалить службу Windows». Ещё
     можно сохранить архив для своего zapret2/winws2.
   - **Keenetic (nfqws2-keenetic).** «Установить на роутер по SSH»: в
     `/opt/etc/nfqws2/nfqws2.conf` заменяются только переменные стратегии
     (с резервной копией), домены дописываются в `lists/user.list`, потом
     nfqws2 перезапускается. Или «Сохранить архив» с README.
   - **zapret-gui.** «Отправить в zapret-gui» сохраняет стратегию
     «AutoTuner: <сайты>» в разделе «Стратегии», применение — отдельный
     вопрос. Или архив для «Стратегии → Импорт».
   - **Другие системы:** архив для zapret2 на Linux/OpenWrt
     (`/opt/zapret2/config`) и строка аргументов.
   Ничего не устанавливается и не применяется без вашего «Да». Одна карточка
   помечена «рекомендуется»: zapret-gui, если указан его адрес, Keenetic,
   если указан адрес роутера, иначе этот компьютер. Ответ последнего действия
   остаётся внизу шага, «Готово» завершает мастер. Адреса и пароли роутера
   общие с «Настройки → Роутер и zapret-gui».
4. **Защита zapret2.** «Включить защиту» держит стратегию запущенной и следит за её
   сайтами. Пока стратегии нет, страница так и говорит и ведёт в «Подбор
   zapret2» или «Эксперт». Если сайт перестал открываться, программа ищет исправление и
   спрашивает, применить ли его (или применяет сама, если вы это разрешили в
   настройках). Кнопка «Не работает сейчас» запускает починку сразу.
5. **Отчёты.** Если подобрать не вышло, «Собрать отчёт» сохранит архив для
   разбора: ваши IP скрыты, домены можно скрыть галочкой. Есть готовый промт
   для Claude. Ничего не отправляется само.
6. **Эксперт.** Импорт чужой стратегии (config zapret2, nfqws2.conf, .cmd
   winws2, строка аргументов, JSON zapret-gui) с проверкой и использованием.
   Если стратегия ссылается на файл списка, которого нет рядом (например
   `--hostlist=C:\zapret\lists\list-general.txt`), программа берёт список
   из «Ресурсов» с тем же именем (`list-general`). После «Использовать»
   рядом появляются «Экспортировать» и «Включить на этом компьютере».
   На вкладке «Стратегия» одну строку `--lua-desync=…` можно проверить на
   своём сайте: «Проверить на сайте» сначала открывает сайт без обхода
   (он должен не открываться, иначе проверять не на чем), затем 5 раз
   полностью загружает его по HTTPS (TCP 443) со стратегией и пишет итог:
   работает, нестабильно или не работает. «Использовать для сайта»
   делает стратегию текущей только для этого сайта (и его поддоменов).
7. **Ресурсы.** Свои хостлисты, ipset'ы, блобы и Lua-скрипты. Имя можно
   ввести с расширением: «youtube.txt» сохранится как «youtube». Есть поиск
   по имени, «Импорт файлов…» (сразу несколько; существующее имя получает
   новую версию, Lua-скрипт приходит черновиком), «Сохранить в файл…»,
   «Копия» (с удалением старого — переименование), счётчик записей и
   повторов с кнопкой «Убрать повторы». В хостлисте `^домен` — только сам
   домен без поддоменов, `!домен` — исключение из этого списка (например,
   `com` и `!vk.com` — все сайты .com, кроме vk.com; работает с zapret2 1.0.8).
8. **Подбор geneva для сайта (geneva вручную).** Свой подбор geneva для одного
   сайта в три шага: «Подбор» — генетический поиск стратегии для
   заблокированного сайта (каждую стратегию программа проверяет полной
   загрузкой страницы, видно поколение, процент, лучший результат и график;
   число потоков настраивается так же, как в «Авто»); «Найденные» —
   стратегии, с которыми сайт загрузился; «Обход» — включение выбранной
   стратегии с живыми счётчиками пакетов и срабатываний. Прогресс подбора,
   найденное и включённый обход сохраняются: остановленный подбор
   продолжается кнопкой «Продолжить», а обход с галочкой «Включать при
   запуске» возвращается после перезапуска программы. С geneva_c 2.0 галочка
   «Добавить методы zapret2» начинает подбор и с разрезов и фейков zapret2
   (тех же, что пробует «Авто»), а в «Библиотеке» рядом со стратегиями Geneva
   есть все TCP-методы zapret2: любую можно взять для обхода. Список «Не
   трогать» со страницы «Авто» действует и здесь: при его изменении
   включённый обход перезапускается. Галочка «Итоговая проверка в браузере»
   (общая с «Авто»): когда подбор закончится, три лучшие найденные стратегии
   по очереди ненадолго включаются на порту сайта, и встроенный браузер
   программы открывает сайт через каждую (на порту 443 должны загрузиться и
   связанные ресурсы: другие имена сайта и его семейства, для YouTube —
   googlevideo.com, ytimg.com; реклама и счётчики не в счёт, а чужие ресурсы,
   которые не грузятся, только записываются в журнал); в «Найденных» рядом с оценкой видно
   «открылся в браузере» или «не прошёл проверку в браузере». На время проверки (до
   минуты на стратегию) стратегия действует на весь трафик порта сайта. Пока работает обход
   geneva («Авто» или одна стратегия), проверка пропускается. Одновременно работает
   только один движок: geneva (авто или вручную) или zapret2.

   ![Ручной подбор geneva](img/manual-geneva.png)

Под каждым пунктом меню написано, для чего он. При закрытии программы
вместе с ней завершаются все запущенные ею процессы (браузер проверки и
другие), агент сам останавливает движок и снимает правила.

Права администратора нужны только агенту, который запускает движок и правила
firewall; окно программы работает без них. При выходе агент снимает все свои
правила.

### Настройки

Настройки разбиты на вкладки: «Интерфейс» (язык, тема, масштаб интерфейса
100–150 %, трей), «Подбор» (глубина подбора с пояснением, обучение, ASN,
авто-применение), «Роутер и zapret-gui», «MCP и мост», «Советник» и
«Данные». Всё сохраняется сразу.

На вкладке «Роутер и zapret-gui» собрано всё подключение к роутеру: адрес
и пароль веб-интерфейса zapret-gui, токен MCP zapret-gui (это не пароль:
он нужен только для подбора на самом роутере), адрес и пароль SSH для
Keenetic. Пароли и токен вводятся один раз за сеанс, общие для мастера и
«Ресурсов» и не пишутся на диск. «Проверить подключение» только читает:
отвечает ли zapret-gui, работает ли его MCP, пускает ли SSH и совпадает ли
ключ роутера с запомненным; на роутере ничего не меняется.

## Чат claude.ai через расширение браузера (мост MCP)

claude.ai не может сам достучаться до программ на вашем ПК и до роутера за
NAT. Мостом служит стороннее расширение браузера, которое умеет подключать
MCP-серверы к веб-чату, а AutoTuner — MCP-сервер, к которому оно
подключается. Цепочка: claude.ai → расширение → AutoTuner (127.0.0.1) →
zapret-gui на роутере (например, 192.168.2.1).

1. **Настройки → MCP и мост:** включите сервер и «Streamable HTTP на
   127.0.0.1». Отметьте нужные разрешения (чтение доступно всегда).
2. **Там же, «Мост для расширения браузера»** (раскрывается):
   - `router_proxy` — чтобы в чате были инструменты zapret-gui роутера (с
     префиксом `gui_`). Нужны адрес и MCP-токен zapret-gui выше; модель их не
     видит. Всё, что zapret-gui не помечает как «только чтение», перед
     выполнением спросит вас в окне AutoTuner с именем инструмента и
     аргументами. Пока AutoTuner сам ставит эксперимент на роутере, такие
     инструменты ждут.
   - Если расширение подключается к AutoTuner напрямую, впишите его Origin
     (`chrome-extension://<id>` — id виден на странице `chrome://extensions`,
     `moz-extension://<uuid>` в Firefox). Остальные сайты и расширения
     получают отказ (403). Токен нужен всегда.
   - Скопируйте готовый фрагмент настройки: URL и заголовок
     `Authorization: Bearer <токен>` (галочка «Показать токен» подставит его).
3. **MCP-SuperAssistant** (расширение с открытым кодом) обычно работает
   через свой локальный прокси `npx @srbhptl39/mcp-superassistant-proxy
   --config mcpconfig.json` (по умолчанию `http://localhost:3006/sse`; в
   расширении укажите адрес прокси). В `mcpconfig.json` добавьте один из
   фрагментов из настроек: через stdio (`ZapretAutoTuner mcp` — подключится
   к уже открытому окну) или через HTTP с заголовком `Authorization`. Прокси
   ходит без Origin, поэтому список разрешённых расширений ему не нужен.
   Внимание: в README проекта (на момент написания) claude.ai нет в списке
   поддерживаемых сайтов — проверьте актуальную версию или используйте форк,
   который его поддерживает.
4. **Другие расширения-мосты** (например, форки «MCP Bridge for Claude.ai»,
   «Claude MCP Client / Injector») подключаются так же: тот же URL
   (Streamable HTTP `/mcp` или legacy SSE `/mcp/sse`) и тот же заголовок.
   Расширение должно уметь отправлять заголовок `Authorization`. Совместимость
   с конкретными расширениями мы не проверяли.

Безопасность: стороннее расширение видит весь обмен, а ответы роутера уходят
в чат claude.ai (адреса в них замаскированы). Подключайте только то
расширение, которому доверяете. Каждый вызов записывается в журнал MCP и
попадает в «Собрать отчёт»; кнопка «Остановить» на баннере обрывает и мост.

## Частые вопросы

**Антивирус ругается на WinDivert / winws2.** WinDivert — драйвер перехвата
пакетов, на котором работает zapret2 в Windows. Антивирусы часто помечают
его как «потенциально нежелательный» из-за самой возможности перехвата.
Файлы в релизе — официальные из bol-van/zapret2, хэш закреплён в
`tools/bundle/zapret2.lock.json`. Добавьте папку программы в исключения.

**VirtualBox / VMware в режиме NAT.** Внутри виртуалки с NAT стратегии,
завязанные на TTL, ведут себя иначе, чем на реальном ПК, а часть пакетов
переписывает сама виртуальная сеть. Подбирайте на реальной машине или в
режиме сетевого моста (bridge).

**Linux: «не найден pkexec».** Установите polkit (`policykit-1` или
`polkit`) или запустите программу от root.

**Проверка в браузере.** Галочка «Проверять найденное в браузере» (мастер
zapret2) и «Итоговая проверка в браузере» (geneva: ручной подбор и «Авто») открывают
сайт во встроенном браузере программы: Chromium без окна из Playwright в
папке `browsers` рядом с программой, каждый раз с чистым временным профилем.
Установленные у вас браузеры, их профили и настройки программа не трогает.
Если папки `browsers` нет, проверка идёт загрузкой страницы самой программой.

**Где хранятся данные.** Всё в одной папке `data` рядом с программой:
настройки, база найденных стратегий, импортированные стратегии, журналы и
экспорт. Portable-копию можно переносить вместе с этой папкой. Данные из
старого места (`%LOCALAPPDATA%\ZapretAutoTuner`, `~/.local/share/ZapretAutoTuner`)
при первом запуске переносятся сюда сами. Если папка `data` уже есть (новая версия
уже запускалась), найденные стратегии geneva, импортированные стратегии и
недостающие настройки старой базы добавляются к новой, а старая база
остаётся на месте под именем `knowledge.db.merged-<дата>`. Если в папку программы писать
нельзя (установка в `C:\Program Files`, `/opt` с владельцем root), данные
остаются в старом месте; запуск «от имени администратора» их тоже не
переносит. Свою папку можно задать переменной `ZT_DATA_DIR`.
Состояние агента с правами администратора хранится отдельно, в защищённой
папке (`C:\ProgramData\ZapretAutoTuner-*`, `/var/lib/zapret-autotuner`):
то, что запускается с правами, не должно лежать там, где его может
подменить обычный пользователь.

**Трей.** В Windows свёрнутое окно по умолчанию уходит в трей. В настройках
можно включить и закрытие окна в трей; тогда программа завершается только
через «Закрыть» в меню значка. В меню значка три пункта: «Открыть окно»,
общий тумблер «Включить обход / Выключить обход» и «Закрыть». Выключение останавливает любой работающий
обход (защиту zapret2, авто-обход geneva, обход geneva для сайта), подборы
продолжаются. Два движка не могут обрабатывать трафик одновременно, поэтому
включение запускает один — тот, что тумблер выключил последним; в первый раз —
защиту zapret2, если стратегия уже есть, иначе авто-обход geneva. Если обход включить или выключить не удалось,
откроется его страница с причиной.

**Телеметрия.** Её нет. Настройки, база знаний и журнал хранятся только
локально (путь показан в настройках).

---

# Zapret2 AutoTuner — user guide

## Install

- **Windows 10/11 x64:** the `…-setup.exe` installer or the `…-portable.zip`.
- **Linux x64 and arm64:** `.deb`, `.rpm` or `.tar.gz`. Needs nftables (or
  iptables) and polkit (`pkexec`). There is no AppImage: the root agent cannot
  start from its FUSE mount.

Check files against `SHA256SUMS.txt`. The bundled engines are unmodified
official builds: zapret2 from bol-van/zapret2's release and geneva_c from
avatarDD/geneva_c's release (with WinDivert from its author's release).

**Administrator rights and portable archives.** The agent runs the engine as
Administrator (root). The installer, `.deb` or `.rpm` are the safe choice: they put
the program into a folder only administrators can change. Unpack a portable archive
(`.zip`, `.tar.gz`) into such a folder too (for example `C:\Program Files\…`, or
`/opt/…` owned by root), not into Downloads or your home. When the engine folder is
writable by a normal user, the agent runs the engine only from its protected copy
verified against `bundle.json` and refuses on a mismatch, but the agent binary itself
cannot be protected that way: a replaced agent gets the rights on its next start.

## Use

The menu has three parts: **Automatic** (the main mode, fits almost everyone),
**Manual · geneva** and **Manual · zapret2** (your own search for one site or
the router) and **Service**. Sections and key settings have a "?" button with a
short hint and an example.

### Auto bypass (the main mode)

The program opens on the Auto bypass page. Turn the switch on and nothing else
needs setting; administrator rights are asked for once.

![Auto bypass](img/auto-en.png)

The program watches all of the PC's traffic: sites (TCP and QUIC), DNS,
WireGuard, OpenVPN, torrent DHT and any other protocol. When connections to a
service fail the way DPI makes them fail, it first checks the service without a
bypass: a bypass is searched only for what is really blocked. Then it tries
ready strategies first: the ones already working for other services and the
starting set (checked strategies for YouTube, Discord, X, Google and other
sites, so the first sites usually open within a minute or two). Only if none
helps does it run geneva's genetic search. After two empty searches the next one
goes wider: more strategies from the library, a population twice as big, and
IP headers tampered as well as TCP.

Throttling counts as a block too: when a page loads, but evenly and slowly (a
shaper, such as YouTube video at 50–100 KB/s), or the download stops at 16 KB, a
strategy counts only if the download with it is faster than the shelf (three
times, but no more than half the link speed) and complete. With geneva_c 2.0
its detector runs beside the bypass: it sees all traffic, notices such a shelf
or a freeze sooner, and measures the link speed this check needs.

A strategy it finds applies to that service's traffic only (its addresses and
ports, or a torrent's local port); the rest of the traffic never goes through
geneva. When a bypass stops working, a new one is searched. With "Final check
in the browser" (on by default) a site's strategy is applied only if the site
also opens with it in the program's own browser; if not, the next one is tried.
The site's related resources are checked too: during a YouTube check the
strategy also reaches googlevideo.com, ytimg.com and the like by name (geneva_c
2.0), and they must load as well. Other resources of the page that fail go to
the log: they have a block of their own, which Auto handles separately.
When the address
itself is blocked (no connection at all), the program says so: only a tunnel
helps there.

- **Working strategies.** One strategy often suits many sites, so they are
  grouped: one row is one strategy with all its services. New services try
  these strategies first.
- **Services** shows each service with a problem; its "⋯" menu checks it now,
  sets its importance, pins its strategy, tries your own strategy, adds it to
  "Do not search" and resets it. Rows keep their places while the search goes
  on; the order is refreshed when you open the page or change the filter
  above the list (by name, address or protocol).
- **Lists.** "Important", "Not important" and "Do not search" take a domain
  (with subdomains), a zone (`*.ru`), a pattern (`*google*`), an address, a
  subnet or a provider's network by its AS number (`AS12389`, its addresses
  come from RIPEstat on saving; only the number is sent). "Do not search"
  services never become problems; a strategy already applied stays. "Never
  touch" takes domains, addresses and subnets only.
- **False blocks.** A site counts as blocked only when the check without a
  bypass fails twice in a row; a certificate with the right name from a root
  your system lacks (the national CA of many .ru sites) is not a block; a
  search that starts more than 5 minutes after the check looks again first.
- **Search threads** sets how many strategies are tried at once (1–32,
  32 by default — the maximum). More
  threads search faster but open more connections to the site. This needs
  geneva_c 1.2 or newer; with an older one the search runs in one thread and
  the program says so.
- **Share strategies.** "Export to a file…" saves the working strategies with
  the names of their services (a domain or a protocol, never your addresses).
  The format is zapret-gui's (`zapret-gui/geneva-strategies`, JSON), so
  zapret-gui on the router opens the file too. "Import from a file…" takes such
  a file or plain text, one strategy per line. Imported strategies are added
  next to yours: working ones are never replaced, and new ones are checked
  (`geneva check`) and tried on your traffic like the starting set. Strategies
  with zapret2's methods (`xfake`, `xsplit`… of geneva_c 2.0) name zapret2's
  fakes the same way in both programs, `z2_<file name>` from `files/fake`, so
  what you find on the PC works in zapret-gui with geneva_c 2.0 and back. A
  strategy that needs a fake your zapret2 lacks is kept but not tried.

The mode stays on across restarts. The window can be minimized to the tray: the
bypass works while the program runs, and Close in the tray menu closes the
program and removes the bypass. On Windows, applying the strategies needs
geneva_c 1.1 or newer.

### Manual

1. **Block check → Check for blocks** shows what is blocked.
2. **zapret2 tuning:** enter sites or pick a ready set and press Start. You
   see the stage, percent, elapsed and remaining time. Stop any time (Stop takes
   the best found so far) or Pause: the current trial finishes and the engine
   stops. What was tried is saved as it goes, so after a pause, closing the
   program or restarting the computer the first step offers "Continue the
   search", and strategies already tried are not run again.
   What was found is checked again at the end: five full loads (one stray miss
   is allowed) and, with the browser box ticked, the page. When the page needs
   other domains (a CDN, images), the program names them: add them as targets
   of their own, the strategy for the main site is kept.
3. **Where to turn it on.** A found strategy works nowhere by itself: the app
   keeps it (`current-solution.json` in the data folder, it survives a restart;
   Block check has "Where to turn it on…"). Each card says where the strategy goes and
   how it is turned on: **this PC** (the built-in zapret2 while AutoTuner is
   open, a Windows service `zt_winws2` that runs without it, or an archive),
   **Keenetic** over SSH (only the strategy variables of `nfqws2.conf` are
   replaced, after a backup) or as an archive, **zapret-gui** (saved as an
   "AutoTuner: <sites>" strategy, applying is a separate question) or as an
   archive, and **other systems**: zapret2 on Linux/OpenWrt, an argument line.
   Nothing is installed or applied without your Yes.
4. **zapret2 protection** keeps the strategy running and repairs it when a site breaks,
   asking first unless you allowed automatic fixes.
5. **Reports** builds an archive for analysis with your IPs masked. Nothing is
   sent anywhere.
6. **Expert** imports and validates someone else's strategy. A list file the
   strategy names but that is not there (`--hostlist=C:\zapret\lists\list-general.txt`)
   is taken from Resources under the same name (`list-general`). After Use,
   Export and Turn on on this computer appear next to it. On the Strategy tab
   a single `--lua-desync=…` line can be checked on your site: Check on the
   site first loads the site without a bypass (it must fail, or there is
   nothing to check), then loads it fully 5 times over HTTPS (TCP 443) with the
   strategy and says whether it works, is unstable or does not work. Use for
   the site makes the strategy current for that site (and its subdomains) only.
7. **Resources** keeps your hostlists, ipsets, blobs and Lua scripts. A name may
   have an extension: "youtube.txt" is saved as "youtube". In a hostlist
   `^domain` means the domain without subdomains and `!domain` excludes it from
   that list (`com` and `!vk.com` are all .com sites but vk.com; zapret2 1.0.8).
8. **Search for a site (manual geneva)** is your own geneva search for one
   site in three steps: Search (a genetic search for a blocked site, every
   strategy judged by a full page load, with the generation, percent, best
   result and a chart; threads are set as in Auto), Found (the strategies the
   site loaded with) and Bypass (turns the chosen strategy on, with live packet
   and trigger counters). Search progress, found strategies and the bypass are
   saved: Continue resumes a stopped search, and a bypass with "Turn on at
   start" comes back after the program restarts. With geneva_c 2.0 the "Add
   zapret2's methods" box also starts the search from zapret2's splits and
   fakes (the ones Auto tries), and the Library lists every TCP method of
   zapret2 next to Geneva's strategies, ready for the bypass. Auto's "never
   touch" list applies here too: a change restarts a running bypass. "Final
   check in the browser" (shared with Auto): when the search ends, the three
   best strategies found are turned on in turn on the site's port for a moment
   and the program's browser opens the site through each (on 443 its related
   resources must load too: the site's other names and its family, such as
   googlevideo.com and ytimg.com for YouTube; ads and counters do not count, and
   other sites' resources that fail only go to the log); Found then says
   "opened in the browser" or "failed the check in the browser" next to the score.
   During the check (up to a minute per strategy) the strategy applies to all
   traffic on the site's port.
   The check is skipped while a geneva bypass runs (Auto or a single
   strategy). Only one
   engine runs at a time: geneva (auto or manual) or zapret2.

Every menu item says what it is for. Closing the program ends every process it
started (the check's browser and others); the agent stops the engine and
removes its rules by itself.

Only the agent runs with administrator rights; it removes its firewall rules
on exit.

## The claude.ai chat through a browser extension (MCP bridge)

claude.ai cannot reach programs on your PC or a router behind NAT. A
third-party browser extension that connects MCP servers to the web chat is the
bridge, and AutoTuner is the MCP server it connects to: claude.ai → extension
→ AutoTuner (127.0.0.1) → zapret-gui on the router (e.g. 192.168.2.1).

1. **Settings → MCP server:** turn the server and "Streamable HTTP on
   127.0.0.1" on and pick the permissions (reading is always allowed).
2. **"Browser extension bridge":**
   - `router_proxy` puts the router's zapret-gui tools (prefix `gui_`) in the
     chat. It needs zapret-gui's address and MCP token above; the model never
     sees them. Anything zapret-gui does not mark read-only asks you in the
     AutoTuner window first, with the tool's name and arguments, and waits
     while AutoTuner runs its own experiment on the router.
   - If the extension connects to AutoTuner itself, add its Origin
     (`chrome-extension://<id>`, the id is on `chrome://extensions`;
     `moz-extension://<uuid>` in Firefox). Other sites and extensions get 403.
     The token is always required.
   - Copy the ready snippet: the URL and the `Authorization: Bearer <token>`
     header ("Show the token" fills it in).
3. **MCP-SuperAssistant** (open source) usually goes through its local proxy
   `npx @srbhptl39/mcp-superassistant-proxy --config mcpconfig.json` (default
   `http://localhost:3006/sse`; point the extension at the proxy). Add one of
   the snippets from Settings to `mcpconfig.json`: stdio (`ZapretAutoTuner
   mcp`, which joins the open window) or HTTP with the `Authorization`
   header. The proxy sends no Origin, so it needs no allowed-extension entry.
   Note: at the time of writing, the project's README does not list claude.ai
   among the supported sites; check the current version or use a fork that
   supports it.
4. **Other bridge extensions** (e.g. forks of "MCP Bridge for Claude.ai" or
   "Claude MCP Client / Injector") connect the same way: the same URL
   (Streamable HTTP `/mcp` or legacy SSE `/mcp/sse`) and the same header. The
   extension must be able to send the `Authorization` header. We have not
   tested specific extensions.

Security: the third-party extension sees all traffic, and the router's answers
go to the claude.ai chat (with addresses masked). Connect only an extension you
trust. Every call is logged in the MCP audit and goes into "Collect report";
Stop on the banner cuts the bridge too.

## FAQ

- **Antivirus flags WinDivert:** it is zapret2's packet capture driver, the
  official file; add the program folder to exclusions.
- **VirtualBox NAT:** tune on the real machine or in bridged mode.
- **Linux "pkexec not found":** install polkit or run as root.
- **Browser check:** the site opens in the program's own browser (Playwright's
  headless Chromium in the `browsers` folder next to the program), with a fresh
  temporary profile each time. Your installed browsers, their profiles and
  settings are never touched. Without the `browsers` folder the program checks
  by loading the page itself.
- **Where the data lives:** all of it in one `data` folder next to the
  program: settings, the found strategies, imports, logs and exports, so a
  portable copy moves with it. Data from the old place
  (`%LOCALAPPDATA%\ZapretAutoTuner`, `~/.local/share/ZapretAutoTuner`) moves
  there at the first start. When a `data` folder is already there (this version ran
  before), the old base's geneva strategies, imports and missing settings are
  added to it, and the old base stays as `knowledge.db.merged-<date>`. When the program folder is not writable
  (`C:\Program Files`, a root-owned `/opt`), the data stays in the old place, and so does it on a "Run as
  administrator" start.
  `ZT_DATA_DIR` sets a folder of your own. The administrator agent keeps its
  state apart, in a protected folder (`C:\ProgramData\ZapretAutoTuner-*`,
  `/var/lib/zapret-autotuner`): what runs with admin rights must not live where
  a user can swap it.
- **Tray:** on Windows a minimized window goes to the tray by default; Settings
  can also make closing the window go to the tray, and then Close in the tray
  menu closes the program. The tray menu has three items: Open the window, a
  common switch "Turn the bypass on / off" and Close. Off stops every bypass (zapret2 protection, geneva Auto,
  geneva's bypass of one site; searches go on). The two engines cannot share
  the traffic, so on starts one: the one the switch turned off last, the first
  time zapret2 protection if there is a strategy, else geneva Auto. When a bypass cannot be switched, its page opens with
  the reason.
- **No telemetry.** All data stays local.

# ADR-001: Java 21 und Spring Boot 4

**Status:** angenommen · **Datum:** 18.12.2026 · **Geändert:** 18.12.2026 (Review W10, N1) · **Entscheider:** Amjad (Stack), Architekt (Details)

## Kontext
Das Projekt soll in zwei Wochen eine Live-Demo liefern. Java ist seine stärkste Sprache. Ein Gateway braucht viele gleichzeitige, I/O-lastige Verbindungen (Agent ↔ Upstream).

## Entscheidung
- Java 21 (LTS), Spring Boot 4, **Spring MVC mit virtuellen Threads** (`spring.threads.virtual.enabled=true`), kein WebFlux.
- Maven, Multi-Module (`gateway`, `demo-servers/*`, `attack-suite`).
- Modularer Monolith; Paketgrenzen per ArchUnit-Test.

## Begründung
- Virtuelle Threads geben blockierendem, gut lesbarem Code die nötige Parallelität; WebFlux wäre schwerer zu erklären und zu debuggen.
- Ein Dienst statt Microservices: weniger Betrieb, trotzdem saubere Module.

## Folgen
- + Schnell lieferbar, gut erklärbar.
- − Python-basierte Konkurrenzprojekte haben mehr MCP-Beispiele; wir schreiben den Proxy-Kern selbst (ADR-002).
- **Jackson 3** (`tools.jackson.databind`, Standard in Spring Boot 4) im ganzen Projekt; der Stufen-Vertrag nutzt `tools.jackson.databind.JsonNode`.
- Das MCP Java SDK wird **nicht** verwendet: es unterstützt MCP 2026-07-28 nach aktuellem Stand nicht und hatte Kompatibilitätsprobleme mit Spring Boot 4 (s. ADR-005). Demo-Server bauen wir selbst mit Spring MVC.
- Regex in Regeln mit **RE2J** (lineare Laufzeit, kein ReDoS).
- T-02 nimmt die aktuelle Spring-Boot-4-Patchversion.

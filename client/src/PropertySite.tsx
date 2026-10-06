import {
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import {
  ArrowUpRight,
  ArrowRight,
  Check,
  Phone,
  Menu,
  X,
  Building2,
  Sparkles,
  CalendarDays,
  Droplets,
  Wind,
  Layers,
  MessageSquare,
} from "lucide-react";
import { LanguageProvider, useLanguage } from "./contexts/LanguageContext";
import ErrorBoundary from "./components/ErrorBoundary";
import {
  business,
  services,
  pageMeta,
  type Bilingual,
  type Service,
} from "../../shared/site";
import { campaignContext, trackIntent } from "./lib/inquiry";
import "./property-site.css";

const photos = "/images/gallery/";
const path = window.location.pathname.replace(/\/$/, "") || "/";
function useCopy() {
  const { t, lang, toggle } = useLanguage();
  return { t, lang, toggle, b: (v: Bilingual) => t(v[0], v[1]) };
}
function QuoteLink({
  children,
  service,
  secondary = false,
}: {
  children?: ReactNode;
  service?: string;
  secondary?: boolean;
}) {
  const { t } = useCopy();
  return (
    <a
      className={`wc-button ${secondary ? "wc-button-outline" : ""}`}
      href={`/contact${service ? `?service=${encodeURIComponent(service)}` : ""}`}
      onClick={() => trackIntent("quote_click", service)}
    >
      {children || t("Request a property quote", "Cotizar mi propiedad")}
      <ArrowUpRight size={18} aria-hidden="true" />
    </a>
  );
}
function Header() {
  const { t, toggle, lang } = useCopy();
  const [open, setOpen] = useState(false);
  const nav = [
    ["/services", "Services", "Servicios"],
    ["/pricing", "Pricing", "Precios"],
    ["/gallery", "Our work", "Trabajos"],
    ["/contact", "Contact", "Contacto"],
  ];
  return (
    <>
      <a className="wc-skip" href="#main">
        {t("Skip to content", "Ir al contenido")}
      </a>
      <div className="wc-top">
        <div className="wc-wrap">
          <span>
            {t(
              "SAN ANTONIO & SURROUNDING COMMUNITIES",
              "SAN ANTONIO Y COMUNIDADES CERCANAS"
            )}
          </span>
          <span>
            {t(
              "20+ years of professional cleaning experience",
              "Más de 20 años de experiencia en limpieza profesional"
            )}
          </span>
        </div>
      </div>
      <header className="wc-header">
        <div className="wc-wrap wc-nav">
          <a
            className="wc-brand"
            href="/"
            aria-label={t("Whistle Clean home", "Whistle Clean inicio")}
          >
            <img
              src="/images/whistle-clean-logo.jpg"
              alt=""
              width="52"
              height="52"
            />
            <span>
              Whistle Clean<small>SAN ANTONIO, TEXAS</small>
            </span>
          </a>
          <nav
            className={open ? "wc-links is-open" : "wc-links"}
            aria-label={t("Main navigation", "Navegación principal")}
            id="site-navigation"
          >
            {nav.map(([url, en, es]) => (
              <a
                href={url}
                key={url}
                aria-current={path === url ? "page" : undefined}
              >
                {t(en, es)}
              </a>
            ))}
          </nav>
          <div className="wc-nav-actions">
            <button
              className="wc-language"
              onClick={toggle}
              lang={lang === "en" ? "es" : "en"}
              aria-label={t("Ver en español", "View in English")}
            >
              {lang === "en" ? "ES" : "EN"}
            </button>
            <a
              href={`tel:${business.tel}`}
              className="wc-nav-phone"
              onClick={() => trackIntent("call_click")}
            >
              <Phone size={16} />
              <span>{business.phone}</span>
            </a>
            <button
              className="wc-menu"
              aria-expanded={open}
              aria-controls="site-navigation"
              aria-label={t("Toggle navigation", "Abrir o cerrar menú")}
              onClick={() => setOpen(!open)}
            >
              {open ? <X /> : <Menu />}
            </button>
          </div>
        </div>
      </header>
    </>
  );
}
function Footer() {
  const { t } = useCopy();
  return (
    <>
      <footer className="wc-footer">
        <div className="wc-wrap wc-footer-grid">
          <div>
            <a href="/" className="wc-footer-brand">
              Whistle Clean<span>San Antonio, Texas</span>
            </a>
            <p>
              {t(
                "Apartment cleaning. Carpets. Common areas. One point of contact for your property.",
                "Apartamentos, alfombras y áreas comunes. Un solo contacto para su propiedad."
              )}
            </p>
            <span className="wc-eyebrow">
              {t("Se habla español", "English spoken")}
            </span>
          </div>
          <div>
            <h2>{t("Explore", "Explore")}</h2>
            <a href="/services">{t("Services", "Servicios")}</a>
            <a href="/pricing">{t("Pricing", "Precios")}</a>
            <a href="/gallery">{t("Job photos", "Fotos de trabajos")}</a>
            <a href="/book">
              {t(
                "Schedule an estimate call",
                "Agendar una llamada de cotización"
              )}
            </a>
          </div>
          <div>
            <h2>
              {t("Let's talk about your property", "Hablemos de su propiedad")}
            </h2>
            <a className="wc-footer-phone" href={`tel:${business.tel}`}>
              {business.phone}
            </a>
            <a href={`mailto:${business.email}`}>{business.email}</a>
            <p>
              19179 Blanco Rd. Suite 105-482
              <br />
              San Antonio, TX 78258
              <br />
              {t(
                "Mailing address · Service at your property",
                "Dirección postal · Servicio en su propiedad"
              )}
            </p>
          </div>
        </div>
        <div className="wc-wrap wc-footer-bottom">
          <span>© {new Date().getFullYear()} Whistle Clean</span>
          <div>
            <a href="/privacy">{t("Privacy", "Privacidad")}</a>
            <a href="/terms">{t("Terms", "Condiciones")}</a>
          </div>
        </div>
      </footer>
      <div className="wc-mobile-actions">
        <a
          href={`tel:${business.tel}`}
          onClick={() => trackIntent("call_click")}
        >
          <Phone size={17} />
          {t("Call", "Llamar")}
        </a>
        <a
          href={`sms:${business.tel}`}
          onClick={() => trackIntent("text_click")}
        >
          <MessageSquare size={17} />
          {t("Text", "Mensaje")}
        </a>
        <a href="/contact" onClick={() => trackIntent("quote_click")}>
          {t("Get a quote", "Cotizar")}
          <ArrowUpRight size={16} />
        </a>
      </div>
    </>
  );
}
function Heading({
  eyebrow,
  title,
  description,
}: {
  eyebrow: string;
  title: string;
  description?: string;
}) {
  return (
    <div className="wc-heading">
      <span className="wc-eyebrow">{eyebrow}</span>
      <h1>{title}</h1>
      {description && <p>{description}</p>}
    </div>
  );
}
function ServiceCards({ all = false }: { all?: boolean }) {
  const { t, b } = useCopy();
  const icons = [
    Building2,
    Sparkles,
    CalendarDays,
    Wind,
    Droplets,
    Layers,
    Wind,
  ];
  return (
    <div className="wc-service-grid">
      {services.slice(0, all ? services.length : 3).map((s, i) => {
        const Icon = icons[i];
        return (
          <a className="wc-service-card" href={`/${s.slug}`} key={s.id}>
            <div className="wc-card-top">
              <Icon size={28} strokeWidth={1.4} />
              <span>0{i + 1}</span>
            </div>
            <h3>{b(s.title)}</h3>
            <p>{b(s.short)}</p>
            <span className="wc-card-link">
              {t("Explore service", "Ver servicio")}
              <ArrowUpRight size={18} />
            </span>
          </a>
        );
      })}
    </div>
  );
}
function Proof({ full = false }: { full?: boolean }) {
  const { t } = useCopy();
  const pairs = [
    {
      before: "job2-bathroom-before.jpg",
      after: "job2-bathroom-after.jpg",
      en: "Bathroom · vacant apartment",
      es: "Baño · apartamento desocupado",
    },
  ];
  return (
    <div className="wc-proof-grid">
      {pairs.slice(0, full ? 2 : 1).map(p => (
        <figure className="wc-proof-card" key={p.before}>
          <div className="wc-photo-pair">
            {[p.before, p.after].map((img, i) => (
              <div key={img}>
                <img
                  src={photos + img}
                  width="1200"
                  height="1600"
                  alt={`${t(p.en, p.es)} — ${i ? t("after cleaning", "después de la limpieza") : t("before cleaning", "antes de la limpieza")}`}
                  loading="lazy"
                />
                <span>{i ? t("After", "Después") : t("Before", "Antes")}</span>
              </div>
            ))}
          </div>
          <figcaption>
            <span>{t(p.en, p.es)}</span>
            <span>
              {t(
                "Whistle Clean job photos",
                "Fotos de trabajos de Whistle Clean"
              )}
            </span>
          </figcaption>
        </figure>
      ))}
    </div>
  );
}
function Process() {
  const { t } = useCopy();
  const steps = [
    [
      "Tell us what is coming up",
      "Cuéntenos qué necesita",
      "Send the property, unit count and services. One unit is a good place to start.",
      "Indique la propiedad, las unidades y los servicios. Puede empezar con una unidad.",
    ],
    [
      "Agree on scope and price",
      "Acordamos alcance y precio",
      "We review condition and access, then confirm the work, price and availability.",
      "Revisamos condiciones y acceso; luego confirmamos el trabajo, precio y disponibilidad.",
    ],
    [
      "Coordinate the cleaning",
      "Coordinamos la limpieza",
      "Combine approved services and arrange access with your property team.",
      "Combinamos los servicios aprobados y coordinamos el acceso con su equipo.",
    ],
  ];
  return (
    <section className="wc-section wc-process">
      <div className="wc-wrap">
        <span className="wc-eyebrow">
          {t("A straightforward start", "Un inicio sencillo")}
        </span>
        <h2>
          {t(
            "From first conversation to first unit.",
            "De la primera conversación a la primera unidad."
          )}
        </h2>
        <div className="wc-process-grid">
          {steps.map(([en, es, body, bodyEs], i) => (
            <article key={en}>
              <span className="wc-step">0{i + 1}</span>
              <h3>{t(en, es)}</h3>
              <p>{t(body, bodyEs)}</p>
            </article>
          ))}
        </div>
      </div>
    </section>
  );
}
function FAQ() {
  const { t } = useCopy();
  const items = [
    [
      "Can we start with just one apartment?",
      "¿Podemos empezar con un solo apartamento?",
      "Yes. Request one vacant-unit clean. We confirm the unit condition, scope, price and availability before scheduling.",
      "Sí. Solicite la limpieza de una unidad desocupada. Confirmamos su estado, alcance, precio y disponibilidad antes de programar.",
    ],
    [
      "Can cleaning and carpet work be coordinated together?",
      "¿Se puede coordinar la limpieza con las alfombras?",
      "Yes. Select both in your request. We will confirm the work and timing together; additional services require approval.",
      "Sí. Seleccione ambos en su solicitud. Confirmaremos el trabajo y los horarios; los servicios adicionales requieren aprobación.",
    ],
    [
      "Do you offer recurring common-area cleaning?",
      "¿Ofrecen limpieza recurrente de áreas comunes?",
      "We can discuss weekly, biweekly or monthly service for leasing offices, laundry rooms, fitness rooms and shared spaces. A walk-through sets the scope and quote.",
      "Podemos acordar servicio semanal, quincenal o mensual para oficinas de arrendamiento, lavanderías, gimnasios y áreas compartidas. Una visita define el alcance y la cotización.",
    ],
    [
      "Does the listed price apply to my property?",
      "¿El precio publicado aplica a mi propiedad?",
      "The rate card shows standard service pricing before applicable tax. Condition, extra work and property-specific agreements affect the final quote. Existing written agreements take precedence.",
      "La lista muestra precios estándar antes de impuestos aplicables. El estado, trabajo adicional y acuerdos específicos determinan la cotización final. Prevalecen los acuerdos escritos vigentes.",
    ],
    [
      "What about vendor paperwork?",
      "¿Cómo se maneja la documentación de proveedores?",
      "Tell us your property’s requirements. Our operations team coordinates vendor documentation and any required insurance certificate with the appropriate provider.",
      "Indique los requisitos de su propiedad. Nuestro equipo de operaciones coordina la documentación de proveedores y los certificados de seguro requeridos con quien corresponda.",
    ],
    [
      "Is a booked estimate call a cleaning appointment?",
      "¿Una llamada de cotización reserva la limpieza?",
      "No. The call is to discuss your needs. A cleaning visit is scheduled separately after scope, condition, access, price and availability are confirmed.",
      "No. La llamada es para conocer sus necesidades. La visita de limpieza se programa después de confirmar alcance, condiciones, acceso, precio y disponibilidad.",
    ],
  ];
  return (
    <section className="wc-section">
      <div className="wc-wrap wc-faq-layout">
        <div>
          <span className="wc-eyebrow">
            {t("Before we begin", "Antes de empezar")}
          </span>
          <h2>{t("A few useful answers.", "Respuestas útiles.")}</h2>
          <p>
            {t(
              "Have a property-specific question? Talk directly with the team.",
              "¿Tiene una pregunta sobre su propiedad? Hable directamente con el equipo."
            )}
          </p>
          <a className="wc-text-link" href={`tel:${business.tel}`}>
            {business.phone}
            <ArrowUpRight size={18} />
          </a>
        </div>
        <div className="wc-faq">
          {items.map(([q, qe, a, ae]) => (
            <details key={q}>
              <summary>
                {t(q, qe)}
                <span aria-hidden="true">+</span>
              </summary>
              <p>{t(a, ae)}</p>
            </details>
          ))}
        </div>
      </div>
    </section>
  );
}
function Closing() {
  const { t } = useCopy();
  return (
    <section className="wc-closing">
      <div className="wc-wrap">
        <div>
          <span className="wc-eyebrow">
            {t(
              "Start with your next vacant unit",
              "Empiece con su próxima unidad vacía"
            )}
          </span>
          <h2>
            {t(
              "Let’s take cleaning off your list.",
              "Deje la limpieza en nuestras manos."
            )}
          </h2>
          <p>
            {t(
              "One unit, several services or a recurring property plan. Tell us what you need.",
              "Una unidad, varios servicios o un plan recurrente. Cuéntenos qué necesita."
            )}
          </p>
        </div>
        <QuoteLink />
      </div>
    </section>
  );
}
function Home() {
  const { t } = useCopy();
  return (
    <>
      <section className="wc-hero">
        <div className="wc-wrap wc-hero-grid">
          <div className="wc-hero-copy">
            <span className="wc-eyebrow">
              {t(
                "CLEANING FOR SAN ANTONIO PROPERTY MANAGERS",
                "LIMPIEZA PARA ADMINISTRADORES EN SAN ANTONIO"
              )}
            </span>
            <h1>
              {t("One property.", "Una propiedad.")}
              <br />
              <em>{t("One cleaning partner.", "Un aliado en limpieza.")}</em>
            </h1>
            <p>
              {t(
                "Apartment deep cleaning, carpets and common areas—coordinated around your property, with scope and price agreed before work.",
                "Limpieza profunda de apartamentos, alfombras y áreas comunes, coordinada para su propiedad y con alcance y precio acordados antes del trabajo."
              )}
            </p>
            <div className="wc-actions">
              <QuoteLink />
              <a
                className="wc-call-link"
                href={`tel:${business.tel}`}
                onClick={() => trackIntent("call_click")}
              >
                <Phone size={17} />
                {business.phone}
              </a>
            </div>
            <div className="wc-hero-note">
              <Check size={16} />
              {t(
                "Start with one unit. Se habla español.",
                "Empiece con una unidad. Hablamos español."
              )}
            </div>
          </div>
          <figure className="wc-hero-photo">
            <img
              src={photos + "job1-living-room-after.jpg"}
              alt={t(
                "Clean apartment living room from the Whistle Clean job gallery",
                "Sala de apartamento limpia de la galería de Whistle Clean"
              )}
              width="1200"
              height="1600"
              fetchPriority="high"
            />
            <figcaption>
              <span>{t("THE FINISHING TOUCH", "EL TOQUE FINAL")}</span>
              <strong>
                {t("Ready for a fresh start.", "Lista para una nueva etapa.")}
              </strong>
              <a href="/gallery">
                {t("See our work", "Ver trabajos")}
                <ArrowUpRight size={17} />
              </a>
            </figcaption>
          </figure>
        </div>
      </section>
      <div className="wc-assurance">
        <div className="wc-wrap">
          <span>
            <b>20+</b> {t("years of experience", "años de experiencia")}
          </span>
          <span>
            <b>{t("One contact", "Un contacto")}</b>{" "}
            {t("for coordinated services", "para coordinar servicios")}
          </span>
          <span>
            <b>{t("Approval first", "Aprobación previa")}</b>{" "}
            {t("for scope & extra work", "del alcance y extras")}
          </span>
        </div>
      </div>
      <section className="wc-section">
        <div className="wc-wrap">
          <div className="wc-section-heading">
            <div>
              <span className="wc-eyebrow">
                {t("THE EVERYDAY ESSENTIALS", "LOS SERVICIOS ESENCIALES")}
              </span>
              <h2>
                {t(
                  "More of your property. Handled.",
                  "Más de su propiedad, atendida."
                )}
              </h2>
            </div>
            <a className="wc-text-link" href="/services">
              {t("All services", "Todos los servicios")}
              <ArrowUpRight size={18} />
            </a>
          </div>
          <ServiceCards />
        </div>
      </section>
      <section className="wc-recurring">
        <div className="wc-wrap wc-recurring-grid">
          <div>
            <span className="wc-eyebrow">
              {t("BEYOND THE VACANT UNIT", "MÁS ALLÁ DE LA UNIDAD VACÍA")}
            </span>
            <h2>
              {t(
                "Your common areas deserve a plan.",
                "Sus áreas comunes merecen un plan."
              )}
            </h2>
            <p>
              {t(
                "Keep leasing offices, laundry rooms and shared spaces on a cleaning schedule. We’ll walk the property with you and build a scope around the areas that need attention.",
                "Mantenga oficinas de arrendamiento, lavanderías y espacios compartidos con un programa de limpieza. Revisaremos la propiedad con usted para definir las áreas que necesitan atención."
              )}
            </p>
            <QuoteLink service="common">
              {t("Discuss a recurring plan", "Consultar un plan recurrente")}
            </QuoteLink>
          </div>
          <div className="wc-schedule">
            <span>{t("YOUR PROPERTY PLAN", "EL PLAN DE SU PROPIEDAD")}</span>
            {[
              ["01", "Leasing offices", "Oficinas de arrendamiento"],
              ["02", "Laundry & fitness rooms", "Lavanderías y gimnasios"],
              ["03", "Shared spaces", "Áreas compartidas"],
            ].map(([n, en, es]) => (
              <div key={n}>
                <small>{n}</small>
                <strong>{t(en, es)}</strong>
                <Check size={19} />
              </div>
            ))}
            <p>
              {t(
                "Weekly · Biweekly · Monthly",
                "Semanal · Quincenal · Mensual"
              )}
            </p>
            <small>
              {t(
                "Frequency and price agreed after a walk-through.",
                "Frecuencia y precio acordados después de una visita."
              )}
            </small>
          </div>
        </div>
      </section>
      <section className="wc-section">
        <div className="wc-wrap wc-proof-layout">
          <div>
            <span className="wc-eyebrow">
              {t("THE WORK SPEAKS", "EL TRABAJO HABLA")}
            </span>
            <h2>
              {t(
                "Details that make a difference.",
                "Detalles que hacen la diferencia."
              )}
            </h2>
            <p>
              {t(
                "A closer look at an apartment bathroom before and after cleaning. Browse the existing job gallery to see the kitchens, bathrooms and living spaces our team has cleaned.",
                "Observe un baño de apartamento antes y después de la limpieza. Explore la galería de cocinas, baños y salas que nuestro equipo ha limpiado."
              )}
            </p>
            <a className="wc-text-link" href="/gallery">
              {t("Explore job photos", "Ver fotos de trabajos")}
              <ArrowUpRight size={18} />
            </a>
          </div>
          <Proof />
        </div>
      </section>
      <section className="wc-specialty-strip">
        <div className="wc-wrap">
          <div>
            <span className="wc-eyebrow">
              {t(
                "WHEN THE PROPERTY NEEDS MORE",
                "CUANDO SU PROPIEDAD NECESITA MÁS"
              )}
            </span>
            <h2>
              {t(
                "Specialty work. Clearly scoped.",
                "Servicios especializados. Alcance claro."
              )}
            </h2>
          </div>
          <p>
            {t(
              "Odor control, clean-water extraction, pressure washing and vent cleaning. The team assesses suitability and confirms the quote before scheduling.",
              "Control de olores, extracción de agua limpia, lavado a presión y limpieza de ventilas. Evaluamos las condiciones y confirmamos la cotización antes de programar."
            )}
          </p>
          <a className="wc-text-link" href="/services#specialty">
            {t("Explore specialty services", "Ver servicios especializados")}
            <ArrowRight size={18} />
          </a>
        </div>
      </section>
      <Process />
      <FAQ />
      <Closing />
    </>
  );
}
function ServicesPage() {
  const { t } = useCopy();
  return (
    <>
      <section className="wc-section">
        <div className="wc-wrap">
          <Heading
            eyebrow={t("OUR SERVICES", "NUESTROS SERVICIOS")}
            title={t(
              "One property. More ways to help.",
              "Una propiedad. Más formas de ayudar."
            )}
            description={t(
              "Choose the cleaning you need today, then build a coordinated plan for the rest of your property.",
              "Elija la limpieza que necesita hoy y coordine un plan para el resto de su propiedad."
            )}
          />
          <ServiceCards />
          <div id="specialty" className="wc-subheading">
            <span className="wc-eyebrow">
              {t("SPECIALTY SERVICES", "SERVICIOS ESPECIALIZADOS")}
            </span>
            <h2>
              {t("Start with an assessment.", "Empezamos con una evaluación.")}
            </h2>
          </div>
          <div className="wc-specialty-grid">
            {services.slice(3).map(s => (
              <ServiceCardDetail key={s.id} service={s} />
            ))}
          </div>
        </div>
      </section>
      <Process />
      <Closing />
    </>
  );
}
function ServiceCardDetail({ service: s }: { service: Service }) {
  const { t, b } = useCopy();
  return (
    <article className="wc-specialty-card">
      <span className="wc-eyebrow">
        {t("ASSESSMENT & QUOTE", "EVALUACIÓN Y COTIZACIÓN")}
      </span>
      <h3>{b(s.title)}</h3>
      <p>{b(s.intro)}</p>
      <a className="wc-text-link" href={`/${s.slug}`}>
        {t("Scope & details", "Alcance y detalles")}
        <ArrowUpRight size={18} />
      </a>
    </article>
  );
}
function ServicePage({ service: s }: { service: Service }) {
  const { t, b } = useCopy();
  return (
    <>
      <section className="wc-section">
        <div className="wc-wrap">
          <a className="wc-breadcrumb" href="/services">
            ← {t("All cleaning services", "Todos los servicios de limpieza")}
          </a>
          <div className="wc-detail-grid">
            <div>
              <Heading
                eyebrow={t(
                  "SAN ANTONIO PROPERTY SERVICES",
                  "SERVICIOS PARA PROPIEDADES EN SAN ANTONIO"
                )}
                title={b(s.title)}
                description={b(s.intro)}
              />
              <ul className="wc-check-list">
                {s.items.map(i => (
                  <li key={i[0]}>
                    <Check size={20} />
                    {b(i)}
                  </li>
                ))}
              </ul>
              <div className="wc-actions">
                {s.id === "extraction" ? (
                  <a
                    className="wc-button"
                    href={`tel:${business.tel}`}
                    onClick={() => trackIntent("call_click", s.id)}
                  >
                    <Phone size={18} />
                    {t("Call about extraction", "Consultar extracción")}
                  </a>
                ) : (
                  <QuoteLink service={s.id} />
                )}
                <a className="wc-text-link" href="/pricing">
                  {t("See pricing", "Ver precios")}
                  <ArrowRight size={17} />
                </a>
              </div>
            </div>
            <aside className="wc-scope">
              <span className="wc-eyebrow">
                {t("BEFORE WE SCHEDULE", "ANTES DE PROGRAMAR")}
              </span>
              <h2>
                {t(
                  "A clear scope. An agreed price.",
                  "Alcance claro. Precio acordado."
                )}
              </h2>
              <p>{b(s.note)}</p>
              <hr />
              <h3>
                {t("Helpful details to share", "Información útil para cotizar")}
              </h3>
              <p>
                {t(
                  "Property name, unit or area count, condition, access details and your preferred timing.",
                  "Nombre de la propiedad, cantidad de unidades o áreas, condiciones, acceso y fecha preferida."
                )}
              </p>
            </aside>
          </div>
        </div>
      </section>
      {s.id === "apartment" && (
        <section className="wc-section wc-soft">
          <div className="wc-wrap">
            <Proof full />
          </div>
        </section>
      )}
      <section className="wc-section">
        <div className="wc-wrap">
          <h2>
            {t("Need more than one service?", "¿Necesita más de un servicio?")}
          </h2>
          <p>
            {t(
              "Include the other areas in the same request so the team can coordinate the work.",
              "Incluya las otras áreas en su solicitud para que el equipo pueda coordinar el trabajo."
            )}
          </p>
          <div className="wc-related">
            {services
              .filter(x => x.id !== s.id)
              .slice(0, 3)
              .map(x => (
                <a href={`/${x.slug}`} key={x.id}>
                  {b(x.title)}
                  <ArrowUpRight size={17} />
                </a>
              ))}
          </div>
        </div>
      </section>
      <Closing />
    </>
  );
}
function Pricing() {
  const { t } = useCopy();
  const units: [[string, string], string][] = [
    [["Efficiency", "Estudio"], "$115"],
    [["1 × 1 apartment", "Apartamento de 1 recámara / 1 baño"], "$125"],
    [["2 × 2 apartment", "Apartamento de 2 recámaras / 2 baños"], "$145"],
    [["3 × 2 apartment", "Apartamento de 3 recámaras / 2 baños"], "$165"],
    [["Touch-up", "Retoque"], "$60"],
  ];
  const carpet: [[string, string], string][] = [
    [["1-bedroom carpet", "Alfombra de 1 recámara"], "$100"],
    [["2-bedroom carpet", "Alfombra de 2 recámaras"], "$120"],
    [["Additional room", "Habitación adicional"], "+$30"],
    [["Pet treatment", "Tratamiento para mascotas"], "+$40"],
    [["Spot treatment", "Tratamiento de manchas"], "+$20"],
    [["Heavy-soil add-on", "Cargo por suciedad intensa"], "+$25"],
  ];
  return (
    <>
      <section className="wc-section">
        <div className="wc-wrap">
          <Heading
            eyebrow={t("A USEFUL STARTING POINT", "UN PUNTO DE PARTIDA CLARO")}
            title={t(
              "Know the price. Agree on the scope.",
              "Conozca el precio. Acordemos el alcance."
            )}
            description={t(
              "Standard vacant-unit and carpet rates, before applicable tax. Final pricing depends on the agreed scope and condition; existing property agreements take precedence.",
              "Precios estándar de unidades desocupadas y alfombras, antes de impuestos aplicables. El precio final depende del alcance y estado; prevalecen los acuerdos vigentes de cada propiedad."
            )}
          />
          <div className="wc-pricing-grid">
            {[
              [
                "Apartment cleaning",
                "Limpieza de apartamentos",
                units,
                "apartment",
              ],
              ["Carpet cleaning", "Limpieza de alfombras", carpet, "carpet"],
            ].map(([en, es, rows, id]) => (
              <article className="wc-price-card" key={en as string}>
                <h2>{t(en as string, es as string)}</h2>
                <dl>
                  {(rows as typeof units).map(([label, price]) => (
                    <div key={label[0]}>
                      <dt>{t(...label)}</dt>
                      <dd>{price}</dd>
                    </div>
                  ))}
                </dl>
                <p>
                  {id === "apartment"
                    ? t(
                        "Heavy-condition cleaning is assessed and quoted before work.",
                        "La limpieza en condiciones difíciles se evalúa y cotiza antes del trabajo."
                      )
                    : t(
                        "Add-ons are separate from the base carpet service.",
                        "Los tratamientos adicionales se cobran aparte del servicio base."
                      )}
                </p>
                <QuoteLink service={id as string}>
                  {t("Request this service", "Solicitar este servicio")}
                </QuoteLink>
              </article>
            ))}
          </div>
          <div className="wc-quote-note">
            <div>
              <h2>
                {t(
                  "Common areas & specialty work",
                  "Áreas comunes y servicios especializados"
                )}
              </h2>
              <p>
                {t(
                  "Recurring common areas, odor treatment, clean-water extraction, pressure washing and vent work are quoted after assessment. Send the areas, conditions and frequency you have in mind.",
                  "Cotizamos áreas comunes recurrentes, tratamiento de olores, extracción de agua limpia, lavado a presión y ventilas después de evaluar. Indique áreas, condiciones y frecuencia."
                )}
              </p>
            </div>
            <QuoteLink secondary />
          </div>
        </div>
      </section>
      <FAQ />
      <Closing />
    </>
  );
}
function Gallery() {
  const { t } = useCopy();
  return (
    <>
      <section className="wc-section">
        <div className="wc-wrap">
          <Heading
            eyebrow={t("OUR WORK", "NUESTRO TRABAJO")}
            title={t("A closer look at clean.", "Vea la limpieza de cerca.")}
            description={t(
              "Photographs from the existing Whistle Clean job gallery. The same bathroom is shown before and after cleaning; other images show completed spaces. Results vary with condition.",
              "Fotografías de la galería de trabajos de Whistle Clean. Se muestra el mismo baño antes y después; las otras imágenes muestran espacios terminados. Los resultados dependen del estado."
            )}
          />
          <Proof full />
          <div className="wc-finished-photos">
            {[
              [
                "job1-living-room-after.jpg",
                "Living room after cleaning",
                "Sala después de la limpieza",
              ],
              [
                "job2-kitchen-after.jpg",
                "Kitchen after cleaning",
                "Cocina después de la limpieza",
              ],
            ].map(([file, en, es]) => (
              <figure key={file}>
                <img
                  src={photos + file}
                  width="1200"
                  height="1600"
                  loading="lazy"
                  alt={t(en, es)}
                />
                <figcaption>{t(en, es)}</figcaption>
              </figure>
            ))}
          </div>
        </div>
      </section>
      <Closing />
    </>
  );
}
function InquiryForm() {
  const { t, b } = useCopy();
  const initial = new URLSearchParams(window.location.search).get("service");
  const [selected, setSelected] = useState<string[]>(
    services.some(s => s.id === initial) ? [initial!] : []
  );
  const [state, setState] = useState<"idle" | "sending" | "success" | "error">(
    "idle"
  );
  const [errorCode, setErrorCode] = useState<"rate" | "delivery">("delivery");
  const error =
    errorCode === "rate"
      ? t(
          "Too many requests. Please call or text us to continue.",
          "Se enviaron demasiadas solicitudes. Llámenos o envíenos un mensaje para continuar."
        )
      : t(
          "We couldn’t confirm delivery. Your details are still here. Please call or email before resubmitting so we can check whether your request arrived.",
          "No pudimos confirmar la entrega. Sus datos siguen aquí. Llame o envíe un correo antes de reenviar para verificar si llegó su solicitud."
        );
  const lock = useRef(false);
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (lock.current) return;
    lock.current = true;
    setState("sending");
    const form = e.currentTarget;
    const data = new FormData(form);
    const get = (key: string) => String(data.get(key) || "").trim();
    const serviceNames = selected.map(
      id => services.find(s => s.id === id)!.title[0]
    );
    const context = campaignContext();
    const message = [
      get("message"),
      get("property") && `Property: ${get("property")}`,
      `Requested services: ${serviceNames.join(", ") || "Please discuss"}`,
      get("referrer") && `Referred by (self-reported): ${get("referrer")}`,
      Object.keys(context).length &&
        `Campaign (self-reported): ${Object.entries(context)
          .map(([k, v]) => `${k}=${v}`)
          .join("; ")}`,
    ]
      .filter(Boolean)
      .join("\n");
    trackIntent("quote_submit");
    try {
      const res = await fetch("/api/quote", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: AbortSignal.timeout(20000),
        body: JSON.stringify({
          name: get("name"),
          email: get("email"),
          phone: get("phone"),
          service:
            selected.length > 1
              ? "Multiple property services"
              : serviceNames[0] || "Property inquiry",
          date: get("date"),
          message,
          wcx_note: get("wcx_note"),
        }),
      });
      const result = await res.json();
      if (!res.ok || result.success !== true)
        throw new Error(res.status === 429 ? "rate" : "delivery");
      setState("success");
      trackIntent("quote_delivered");
      form.reset();
      setSelected([]);
    } catch (err) {
      setErrorCode(
        err instanceof Error && err.message === "rate" ? "rate" : "delivery"
      );
      setState("error");
      trackIntent("quote_error");
    } finally {
      lock.current = false;
    }
  }
  if (state === "success")
    return (
      <div className="wc-form wc-success" role="status">
        <Check size={36} />
        <h2>
          {t(
            "Your request reached our team.",
            "Su solicitud llegó a nuestro equipo."
          )}
        </h2>
        <p>
          {t(
            "We’ll review your needs and contact you about scope, pricing and availability. This is an inquiry, not a confirmed cleaning appointment.",
            "Revisaremos sus necesidades y le contactaremos para confirmar alcance, precio y disponibilidad. Esto es una solicitud, no una cita de limpieza confirmada."
          )}
        </p>
        <a className="wc-button" href={`tel:${business.tel}`}>
          {t("Call the team", "Llamar al equipo")}
          <Phone size={17} />
        </a>
        <button className="wc-text-link" onClick={() => setState("idle")}>
          {t("Start another request", "Iniciar otra solicitud")}
        </button>
      </div>
    );
  return (
    <form className="wc-form" onSubmit={submit} aria-busy={state === "sending"}>
      <h2>
        {t("Tell us what needs cleaning.", "Cuéntenos qué necesita limpiar.")}
      </h2>
      <p>
        {t(
          "Only your name and email are required.",
          "Solo su nombre y correo son obligatorios."
        )}
      </p>
      <div className="wc-field-row">
        <label>
          {t("Name *", "Nombre *")}
          <input name="name" autoComplete="name" maxLength={100} required />
        </label>
        <label>
          {t("Email *", "Correo *")}
          <input
            name="email"
            type="email"
            autoComplete="email"
            maxLength={200}
            required
          />
        </label>
      </div>
      <label>
        {t(
          "Property / community (optional)",
          "Propiedad / comunidad (opcional)"
        )}
        <input name="property" autoComplete="organization" maxLength={120} />
      </label>
      <fieldset>
        <legend>
          {t(
            "Services you’re interested in (optional)",
            "Servicios de interés (opcional)"
          )}
        </legend>
        <div className="wc-service-options">
          {services.map(s => (
            <label
              key={s.id}
              className={selected.includes(s.id) ? "is-selected" : ""}
            >
              <input
                type="checkbox"
                checked={selected.includes(s.id)}
                onChange={e =>
                  setSelected(prev =>
                    e.target.checked
                      ? [...prev, s.id]
                      : prev.filter(v => v !== s.id)
                  )
                }
              />
              {b(s.title)}
            </label>
          ))}
        </div>
      </fieldset>
      <label>
        {t("What should we know? (optional)", "¿Qué debemos saber? (opcional)")}
        <textarea
          name="message"
          rows={3}
          maxLength={1000}
          placeholder={t(
            "Unit count, condition, access and preferred timing…",
            "Unidades, condiciones, acceso y fecha preferida…"
          )}
        />
      </label>
      <details className="wc-optional">
        <summary>
          {t(
            "Add phone, preferred date or referral (optional)",
            "Agregar teléfono, fecha o referencia (opcional)"
          )}
        </summary>
        <div className="wc-field-row">
          <label>
            {t("Phone", "Teléfono")}
            <input name="phone" type="tel" autoComplete="tel" maxLength={30} />
          </label>
          <label>
            {t("Preferred date", "Fecha preferida")}
            <input name="date" type="date" />
          </label>
        </div>
        <label>
          {t("Who referred you?", "¿Quién le recomendó?")}
          <input name="referrer" maxLength={80} />
        </label>
      </details>
      <div className="wc-honeypot" aria-hidden="true">
        <label>
          Leave empty
          <input name="wcx_note" tabIndex={-1} autoComplete="off" />
        </label>
      </div>
      <p className="wc-form-policy">
        {t(
          "We use these details to respond to your request. See our ",
          "Usamos estos datos para responder a su solicitud. Consulte la "
        )}
        <a href="/privacy">{t("privacy notice", "política de privacidad")}</a>.
      </p>
      {state === "error" && (
        <div className="wc-form-error" role="alert">
          <p>{error}</p>
          <a href={`tel:${business.tel}`}>{business.phone}</a> ·{" "}
          <a href={`mailto:${business.email}`}>{business.email}</a>
        </div>
      )}
      <button
        className="wc-button"
        type="submit"
        disabled={state === "sending"}
      >
        {state === "sending"
          ? t("Sending your request…", "Enviando su solicitud…")
          : t("Send my quote request", "Enviar mi solicitud")}
        <ArrowUpRight size={18} />
      </button>
      <p className="wc-small">
        {t(
          "Scheduling is confirmed after we agree on scope and price.",
          "Confirmamos la fecha después de acordar alcance y precio."
        )}
      </p>
    </form>
  );
}
function Contact() {
  const { t } = useCopy();
  return (
    <section className="wc-section">
      <div className="wc-wrap">
        <Heading
          eyebrow={t("LET’S GET STARTED", "EMPECEMOS")}
          title={t(
            "Your next clean starts here.",
            "Su próxima limpieza empieza aquí."
          )}
          description={t(
            "One vacant unit, carpet cleaning or an ongoing property plan. Reach the team directly or send a few details.",
            "Una unidad vacía, alfombras o un plan recurrente. Contacte al equipo o envíenos los detalles."
          )}
        />
        <div className="wc-contact-grid">
          <aside className="wc-contact-info">
            <span className="wc-eyebrow">
              {t("CALL OR TEXT FABRIZIO", "LLAME O ESCRIBA A FABRIZIO")}
            </span>
            <a
              className="wc-contact-phone"
              href={`tel:${business.tel}`}
              onClick={() => trackIntent("call_click")}
            >
              {business.phone}
            </a>
            <div className="wc-actions">
              <a
                className="wc-button wc-button-outline"
                href={`sms:${business.tel}`}
                onClick={() => trackIntent("text_click")}
              >
                <MessageSquare size={17} />
                {t("Send a text", "Enviar mensaje")}
              </a>
            </div>
            <p>
              {t(
                "Send photos by text when helpful. For water extraction, call to discuss conditions and availability.",
                "Puede enviar fotos por mensaje. Para extracción de agua, llame para consultar condiciones y disponibilidad."
              )}
            </p>
            <hr />
            <a
              className="wc-email"
              href={`mailto:${business.email}`}
              onClick={() => trackIntent("email_click")}
            >
              {business.email}
            </a>
            <p>
              {t(
                "Leo / existing account questions:",
                "Leo / consultas de cuentas existentes:"
              )}
              <br />
              <a href="tel:+12104145688">(210) 414-5688</a>
            </p>
            <p>
              {t(
                "San Antonio & surrounding communities. Se habla español.",
                "San Antonio y comunidades cercanas. Hablamos español."
              )}
            </p>
            <a className="wc-text-link" href="/book">
              {t("Prefer an estimate call?", "¿Prefiere agendar una llamada?")}
              <ArrowUpRight size={17} />
            </a>
            <div className="wc-scope-small">
              <strong>
                {t("Vendor onboarding", "Registro de proveedores")}
              </strong>
              <p>
                {t(
                  "Share your property’s requirements. Our operations team handles documentation and final service approval.",
                  "Comparta los requisitos de su propiedad. Operaciones se encarga de la documentación y la aprobación final del servicio."
                )}
              </p>
            </div>
          </aside>
          <InquiryForm />
        </div>
      </div>
    </section>
  );
}
function Book() {
  const { t } = useCopy();
  const [show, setShow] = useState(false);
  const raw =
    import.meta.env.VITE_CALENDLY_URL ||
    "https://calendly.com/navaxtechnologies/cleaning-estimate";
  let booking = "https://calendly.com/navaxtechnologies/cleaning-estimate";
  try {
    const u = new URL(raw);
    if (u.protocol === "https:" && u.hostname === "calendly.com")
      booking = u.href;
  } catch {
    /* Use documented fallback. */
  }
  return (
    <section className="wc-section">
      <div className="wc-wrap wc-narrow">
        <Heading
          eyebrow={t("A CONVERSATION FIRST", "PRIMERO, UNA CONVERSACIÓN")}
          title={t(
            "Schedule an estimate call.",
            "Agende una llamada de cotización."
          )}
          description={t(
            "Choose a time to discuss your property. This reserves a conversation—not a cleaning crew. Work is scheduled after scope, condition, price and availability are confirmed.",
            "Elija un horario para hablar de su propiedad. Reserva una conversación, no un equipo de limpieza. Programamos el trabajo después de confirmar alcance, condiciones, precio y disponibilidad."
          )}
        />
        <div className="wc-book-panel">
          <CalendarDays size={32} />
          <h2>
            {t(
              "Talk through your cleaning needs.",
              "Hablemos de sus necesidades de limpieza."
            )}
          </h2>
          <p>
            {t(
              "Bring your property name, service list and timing. The calendar opens through Calendly.",
              "Tenga a mano el nombre de la propiedad, los servicios y las fechas. El calendario funciona con Calendly."
            )}
          </p>
          <div className="wc-actions">
            <button
              className="wc-button"
              onClick={() => {
                setShow(true);
                trackIntent("calendar_open");
              }}
            >
              {t("Show available call times", "Ver horarios para llamada")}
              <ArrowRight size={18} />
            </button>
            <a
              className="wc-text-link"
              href={booking}
              target="_blank"
              rel="noreferrer"
            >
              {t("Open calendar separately", "Abrir calendario por separado")}
              <ArrowUpRight size={17} />
            </a>
          </div>
          {show && (
            <iframe
              className="wc-calendar"
              src={booking}
              title={t(
                "Schedule a Whistle Clean estimate call",
                "Agendar una llamada de cotización con Whistle Clean"
              )}
              loading="lazy"
            />
          )}
        </div>
        <p>
          {t("Prefer to talk now? Call ", "¿Prefiere hablar ahora? Llame al ")}
          <a href={`tel:${business.tel}`}>{business.phone}</a>
          {t(
            " to check availability, or ",
            " para consultar disponibilidad, o "
          )}
          <a href="/contact">
            {t("send a quote request", "envíe una solicitud")}
          </a>
          .
        </p>
      </div>
    </section>
  );
}
function Legal({ privacy }: { privacy: boolean }) {
  const { t } = useCopy();
  const rows = privacy
    ? [
        [
          "Information you provide",
          "Información que proporciona",
          "The inquiry form collects your name and email, plus any optional phone number, property details, service preferences, date, message and referral information you provide. Please do not include sensitive resident information, payment details or access codes.",
          "El formulario recoge su nombre y correo, además de teléfono, datos de la propiedad, servicios, fecha, mensaje y referencia que proporcione opcionalmente. No incluya datos sensibles de residentes, pagos ni códigos de acceso.",
        ],
        [
          "How we use it",
          "Cómo la usamos",
          "We use inquiry details to respond, assess the requested work and coordinate service. The form is not an enrollment in automated marketing messages. Information may be processed by our website host and the Google services used to receive and manage inquiries.",
          "Usamos los datos para responder, evaluar el trabajo y coordinar el servicio. El formulario no lo inscribe en mensajes automáticos de publicidad. El alojamiento del sitio y los servicios de Google utilizados para gestionar consultas pueden procesar los datos.",
        ],
        [
          "Browser storage and optional services",
          "Almacenamiento y servicios opcionales",
          "Your language choice is stored in your browser. Campaign labels from supported links may be kept for the current browser session and included with an inquiry to help identify its source. The calendar loads only when you choose to open it; Calendly handles that interaction under its own privacy policy.",
          "El navegador guarda su idioma. Las etiquetas de campaña de enlaces compatibles pueden guardarse durante la sesión e incluirse en la consulta para identificar su origen. El calendario se carga cuando elige abrirlo; Calendly gestiona esa interacción según su política de privacidad.",
        ],
        [
          "Questions about your information",
          "Consultas sobre sus datos",
          "Contact whistleclean100@gmail.com to ask about your inquiry information or request a correction or deletion. We will review your request, including records that may need to be retained for service or legal requirements.",
          "Escriba a whistleclean100@gmail.com para consultar sus datos o solicitar correcciones o eliminación. Revisaremos la solicitud y los registros que deban conservarse por requisitos del servicio o legales.",
        ],
      ]
    : [
        [
          "Quotes and pricing",
          "Cotizaciones y precios",
          "Published rates describe standard services before applicable tax. Condition, access, additional work and written property agreements can affect the final quote. Existing written agreements take precedence. Additional scope requires approval before work.",
          "Los precios publicados describen servicios estándar antes de impuestos aplicables. El estado, acceso, trabajo adicional y acuerdos escritos pueden afectar la cotización final. Prevalecen los acuerdos escritos vigentes. Todo trabajo adicional requiere aprobación previa.",
        ],
        [
          "Scheduling and access",
          "Programación y acceso",
          "A form submission or estimate call is not a confirmed cleaning appointment. The team confirms suitability, scope, price, access and availability before scheduling. Unsafe conditions may prevent the team from performing the requested work.",
          "Enviar un formulario o reservar una llamada no confirma una cita de limpieza. El equipo confirma condiciones, alcance, precio, acceso y disponibilidad antes de programar. Las condiciones inseguras pueden impedir el trabajo.",
        ],
        [
          "Service limits",
          "Límites del servicio",
          "Whistle Clean provides cleaning services; paint, repairs and flooring installation are not included. Clean-water extraction is assessed separately and is not a promise of full restoration. Odor and specialty results depend on condition and approved treatment.",
          "Whistle Clean ofrece servicios de limpieza; no incluye pintura, reparaciones ni instalación de pisos. La extracción de agua limpia se evalúa aparte y no constituye una promesa de restauración completa. Los resultados de olores y servicios especializados dependen de las condiciones y el tratamiento aprobado.",
        ],
        [
          "Changes and questions",
          "Cambios y consultas",
          "Contact the team about rescheduling, access changes or concerns with an agreed scope. Property-specific service terms are confirmed directly with the operations team.",
          "Contacte al equipo para cambios de fecha, acceso o dudas sobre el alcance acordado. Las condiciones específicas de cada propiedad se confirman con operaciones.",
        ],
      ];
  return (
    <section className="wc-section">
      <article className="wc-wrap wc-narrow">
        <Heading
          eyebrow="WHISTLE CLEAN"
          title={
            privacy
              ? t("Privacy notice", "Aviso de privacidad")
              : t(
                  "Service & website terms",
                  "Condiciones del servicio y del sitio"
                )
          }
        />
        {rows.map(([h, he, body, be]) => (
          <section className="wc-legal-section" key={h}>
            <h2>{t(h, he)}</h2>
            <p>{t(body, be)}</p>
          </section>
        ))}
        <p>
          <a href={`mailto:${business.email}`}>{business.email}</a> ·{" "}
          <a href={`tel:${business.tel}`}>{business.phone}</a>
        </p>
      </article>
    </section>
  );
}
function Site() {
  const { t } = useCopy();
  const service = services.find(s => path === `/${s.slug}`);
  const meta = pageMeta[path];
  useEffect(() => {
    campaignContext();
    if (meta) document.title = meta.title;
  }, [meta]);
  let page: ReactNode;
  if (path === "/") page = <Home />;
  else if (service) page = <ServicePage service={service} />;
  else if (path === "/services") page = <ServicesPage />;
  else if (path === "/pricing") page = <Pricing />;
  else if (path === "/gallery") page = <Gallery />;
  else if (path === "/contact") page = <Contact />;
  else if (path === "/book") page = <Book />;
  else if (path === "/privacy" || path === "/terms")
    page = <Legal privacy={path === "/privacy"} />;
  else
    page = (
      <section className="wc-section">
        <div className="wc-wrap">
          <Heading
            eyebrow="404"
            title={t(
              "This page isn’t here.",
              "Esta página no está disponible."
            )}
          />
          <a className="wc-button" href="/">
            {t("Back to the homepage", "Volver al inicio")}
          </a>
        </div>
      </section>
    );
  return (
    <div className="property-site">
      <Header />
      <main id="main" tabIndex={-1}>
        {page}
      </main>
      <Footer />
    </div>
  );
}
export default function PropertySite() {
  return (
    <ErrorBoundary>
      <LanguageProvider>
        <Site />
      </LanguageProvider>
    </ErrorBoundary>
  );
}

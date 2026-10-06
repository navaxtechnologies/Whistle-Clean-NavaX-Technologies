export const business = {
  name: "Whistle Clean",
  origin: "https://www.whistlecleantexas.com",
  phone: "(210) 859-4422",
  tel: "+12108594422",
  email: "whistleclean100@gmail.com",
};
export type Bilingual = readonly [string, string];
export type Service = {
  id: string;
  slug: string;
  title: Bilingual;
  short: Bilingual;
  intro: Bilingual;
  items: Bilingual[];
  note: Bilingual;
};
export const services: Service[] = [
  {
    id: "apartment",
    slug: "apartment-cleaning-san-antonio",
    title: ["Apartment deep cleaning", "Limpieza profunda de apartamentos"],
    short: [
      "A fresh start for your next resident.",
      "Una nueva etapa para su próximo residente.",
    ],
    intro: [
      "Detailed cleaning for vacant apartments and move-outs in San Antonio. Start with one unit, or coordinate several with our team.",
      "Limpieza detallada de apartamentos desocupados en San Antonio. Empiece con una unidad o coordine varias con nuestro equipo.",
    ],
    items: [
      [
        "Kitchens, appliances and bathrooms within the agreed scope",
        "Cocinas, electrodomésticos y baños según el alcance acordado",
      ],
      [
        "Floors, surfaces and touch-up cleaning",
        "Pisos, superficies y limpieza de retoque",
      ],
      [
        "Add carpet cleaning to the same request",
        "Agregue limpieza de alfombras a la misma solicitud",
      ],
    ],
    note: [
      "Cleaning only. Paint, repairs and flooring installation are not included. Unit condition and scope are confirmed before work.",
      "Solo limpieza. No incluye pintura, reparaciones ni instalación de pisos. Confirmamos el estado y el alcance antes de trabajar.",
    ],
  },
  {
    id: "carpet",
    slug: "carpet-cleaning-san-antonio",
    title: ["Carpet cleaning", "Limpieza de alfombras"],
    short: [
      "Add the carpet to the cleaning visit.",
      "Incluya las alfombras en la visita de limpieza.",
    ],
    intro: [
      "Carpet shampoo for vacant apartments, with separately priced spot, pet and heavy-soil treatments. Tell us the room count and condition so the right work is included.",
      "Lavado de alfombras en apartamentos desocupados, con tratamientos de manchas, mascotas y suciedad intensa cotizados por separado. Indique las habitaciones y su estado.",
    ],
    items: [
      [
        "One- and two-bedroom apartment carpet cleaning",
        "Limpieza de alfombras en apartamentos de una y dos recámaras",
      ],
      [
        "Spot treatment $20; heavy-soil add-on $25",
        "Tratamiento de manchas $20; cargo por suciedad intensa $25",
      ],
      [
        "Pet treatment $40; additional room $30",
        "Tratamiento para mascotas $40; habitación adicional $30",
      ],
    ],
    note: [
      "Stains, wear and odor are assessed on site. Treatment does not guarantee removal of permanent discoloration or damage.",
      "Evaluamos manchas, desgaste y olores en el lugar. El tratamiento no garantiza eliminar decoloración permanente ni daños.",
    ],
  },
  {
    id: "common",
    slug: "common-area-cleaning-san-antonio",
    title: ["Common-area cleaning", "Limpieza de áreas comunes"],
    short: [
      "Keep the spaces between units cared for.",
      "Mantenga cuidadas las áreas compartidas.",
    ],
    intro: [
      "A cleaning schedule built around your community: leasing offices, laundry rooms, fitness rooms and shared spaces. Request one visit or a recurring property plan.",
      "Un programa de limpieza adaptado a su comunidad: oficinas de arrendamiento, lavanderías, gimnasios y espacios compartidos. Solicite una visita o un plan recurrente.",
    ],
    items: [
      [
        "Weekly, biweekly or monthly schedules by agreement",
        "Programas semanales, quincenales o mensuales según acuerdo",
      ],
      [
        "A room-by-room scope based on your property walk-through",
        "Alcance por área definido durante la visita a la propiedad",
      ],
      [
        "Combine common areas with apartment and carpet work",
        "Combine áreas comunes con limpieza de apartamentos y alfombras",
      ],
    ],
    note: [
      "Pricing is quoted after reviewing area, condition and frequency. Existing property agreements keep their agreed rates.",
      "Cotizamos según el área, su estado y la frecuencia. Se respetan las tarifas de los acuerdos vigentes de cada propiedad.",
    ],
  },
  {
    id: "odor",
    slug: "odor-control-san-antonio",
    title: ["Vacant-unit odor control", "Control de olores en unidades vacías"],
    short: [
      "Assess the source. Agree on the treatment.",
      "Evaluamos el origen y acordamos el tratamiento.",
    ],
    intro: [
      "Odor treatment for vacant, unoccupied units starts with an assessment of the source and condition. The team confirms the cleaning and treatment needed before scheduling.",
      "El tratamiento de olores en unidades desocupadas comienza con una evaluación del origen y las condiciones. Confirmamos la limpieza y el tratamiento antes de programar.",
    ],
    items: [
      [
        "Source and condition reviewed before a quote",
        "Evaluación del origen y las condiciones antes de cotizar",
      ],
      [
        "Deep cleaning and treatment scope agreed together",
        "Alcance acordado de limpieza profunda y tratamiento",
      ],
      [
        "Severe odors priced individually",
        "Cotización individual para olores intensos",
      ],
    ],
    note: [
      "Vacant, unoccupied units only. The crew confirms treatment, access restrictions and re-entry instructions. Results depend on the source and condition.",
      "Solo unidades desocupadas. El equipo confirma el tratamiento, las restricciones de acceso y el reingreso. Los resultados dependen del origen y las condiciones.",
    ],
  },
  {
    id: "extraction",
    slug: "water-extraction-san-antonio",
    title: ["Clean-water extraction", "Extracción de agua limpia"],
    short: [
      "Confirm the condition before the crew arrives.",
      "Confirme las condiciones antes de la visita.",
    ],
    intro: [
      "Extraction for qualifying clean-water incidents in apartments. Call with the water source, affected surface and approximate area so the team can assess whether the work is suitable.",
      "Extracción para incidentes de agua limpia aptos para este servicio en apartamentos. Llame e indique el origen del agua, la superficie y el área aproximada para evaluar el trabajo.",
    ],
    items: [
      [
        "Affected carpet or vinyl area assessed on site",
        "Evaluación del área afectada de alfombra o vinilo",
      ],
      [
        "Scope and price confirmed before work",
        "Alcance y precio confirmados antes del trabajo",
      ],
      [
        "Drying equipment and monitoring quoted separately, if available",
        "Equipo de secado y monitoreo cotizados por separado, si están disponibles",
      ],
    ],
    note: [
      "Extraction is not a complete restoration service. Contaminated water, sewage, mold and unsafe structures require a qualified specialist. Availability is confirmed by phone.",
      "La extracción no equivale a una restauración completa. Agua contaminada, aguas residuales, moho y estructuras inseguras requieren un especialista calificado. Confirme disponibilidad por teléfono.",
    ],
  },
  {
    id: "pressure",
    slug: "pressure-washing-san-antonio",
    title: ["Pressure washing", "Lavado a presión"],
    short: [
      "A cleaner approach to your common spaces.",
      "Áreas exteriores más limpias y cuidadas.",
    ],
    intro: [
      "Exterior cleaning for property surfaces and common areas. A walk-through determines the surface, access, condition and water-handling requirements before pricing.",
      "Limpieza exterior de superficies y áreas comunes. Una visita permite revisar superficies, acceso, condiciones y manejo del agua antes de cotizar.",
    ],
    items: [
      [
        "Walkways and suitable exterior common-area surfaces",
        "Andadores y superficies exteriores aptas de áreas comunes",
      ],
      [
        "Surface condition and access reviewed first",
        "Revisión previa de la superficie y el acceso",
      ],
      [
        "Additional areas need approval before work",
        "Las áreas adicionales requieren aprobación previa",
      ],
    ],
    note: [
      "Quote required. Surface suitability and wastewater handling are part of the assessment.",
      "Requiere cotización. Evaluamos la compatibilidad de la superficie y el manejo del agua residual.",
    ],
  },
  {
    id: "vents",
    slug: "vent-cleaning-san-antonio",
    title: ["Dryer vents & air ducts", "Ventilas de secadora y ductos de aire"],
    short: [
      "Plan the work across your property.",
      "Coordine el trabajo en toda su propiedad.",
    ],
    intro: [
      "Assessment-led vent and duct cleaning for qualifying systems. Send the unit count and access details to discuss an individual visit or coordinated property service.",
      "Limpieza de ventilas y ductos en sistemas aptos, sujeta a evaluación. Indique la cantidad de unidades y los detalles de acceso para coordinar el servicio.",
    ],
    items: [
      [
        "Dryer vent and air duct assessment",
        "Evaluación de ventilas de secadora y ductos de aire",
      ],
      [
        "System access, registers and condition reviewed",
        "Revisión de acceso, rejillas y condiciones del sistema",
      ],
      [
        "Multiple units scoped together",
        "Evaluación conjunta de varias unidades",
      ],
    ],
    note: [
      "The crew confirms system eligibility and final pricing. No HVAC repair or health-performance guarantee is included.",
      "El equipo confirma si el sistema es apto y el precio final. No incluye reparación de climatización ni garantías sobre salud o rendimiento.",
    ],
  },
];
export const pageMeta: Record<string, { title: string; description: string }> =
  {
    "/": {
      title:
        "Apartment, Carpet & Common-Area Cleaning | Whistle Clean San Antonio",
      description:
        "San Antonio apartment deep cleaning, carpet cleaning and recurring common-area care. View unit prices, see job photos and request a property quote.",
    },
    "/services": {
      title: "Property Cleaning Services | Whistle Clean San Antonio",
      description:
        "Apartment deep cleaning, carpets, common areas, odor treatment, vents, pressure washing and clean-water extraction. Scope approved before work.",
    },
    "/pricing": {
      title: "Apartment & Carpet Cleaning Prices | Whistle Clean San Antonio",
      description:
        "Standard apartment and carpet cleaning rates. Property agreements, condition and scope determine the final quote. Applicable tax is additional.",
    },
    "/gallery": {
      title: "Cleaning Job Photos | Whistle Clean San Antonio",
      description:
        "View Whistle Clean apartment cleaning photographs, including a matched bathroom before-and-after and completed kitchen examples.",
    },
    "/contact": {
      title: "Request a Property Cleaning Quote | Whistle Clean",
      description:
        "Call or text (210) 859-4422 or request a quote for apartment, carpet and common-area cleaning in San Antonio. Start with one unit or a recurring plan.",
    },
    "/book": {
      title: "Schedule an Estimate Call | Whistle Clean San Antonio",
      description:
        "Discuss your cleaning needs. An estimate call does not reserve a cleaning crew; scope, price and availability are confirmed separately.",
    },
    "/privacy": {
      title: "Privacy | Whistle Clean",
      description:
        "How Whistle Clean uses information submitted through its property cleaning website and inquiry form.",
    },
    "/terms": {
      title: "Service & Website Terms | Whistle Clean",
      description:
        "How quotes, property-specific pricing, scope approval and scheduling work at Whistle Clean.",
    },
  };
for (const service of services)
  pageMeta[`/${service.slug}`] = {
    title: `${service.title[0]} in San Antonio | Whistle Clean`,
    description: service.intro[0],
  };

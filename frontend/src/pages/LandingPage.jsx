import Navbar from '../components/layout/Navbar.jsx';
import Footer from '../components/layout/Footer.jsx';
import HeroSection from '../components/sections/HeroSection.jsx';
import ToolsStripSection from '../components/sections/ToolsStripSection.jsx';
import AboutSection from '../components/sections/AboutSection.jsx';
import CapabilitiesSection from '../components/sections/CapabilitiesSection.jsx';
import SupportedInputsSection from '../components/sections/SupportedInputsSection.jsx';
import HowItWorksSection from '../components/sections/HowItWorksSection.jsx';
import FindingsSection from '../components/sections/FindingsSection.jsx';
import WhyWebSentrySection from '../components/sections/WhyWebSentrySection.jsx';
import SecuritySection from '../components/sections/SecuritySection.jsx';
import FaqSection from '../components/sections/FaqSection.jsx';
import FinalCtaSection from '../components/sections/FinalCtaSection.jsx';

/**
 * Complete WebSentry Landing Page assembled in exact Figma order (node-id 1:2).
 * HeroSection embeds HeroDashboardPreview; FindingsSection embeds FindingsTablePreview.
 */
export default function LandingPage() {
  return (
    <>
      <Navbar />
      <main>
        <HeroSection />
        <ToolsStripSection />
        <AboutSection />
        <CapabilitiesSection />
        <SupportedInputsSection />
        <HowItWorksSection />
        <FindingsSection />
        <WhyWebSentrySection />
        <SecuritySection />
        <FaqSection />
        <FinalCtaSection />
      </main>
      <Footer />
    </>
  );
}

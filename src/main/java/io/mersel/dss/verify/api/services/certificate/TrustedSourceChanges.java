package io.mersel.dss.verify.api.services.certificate;

import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import org.slf4j.Logger;

import java.util.List;

/**
 * Güven kaynağı yeniden kurulurken yeni listede olmayan (artık güvenilmeyen) sertifikaları loglar.
 */
final class TrustedSourceChanges {

    private TrustedSourceChanges() {
    }

    /** @return önceki kaynakta olup yenisinde olmayan sertifika sayısı */
    static int logRemoved(Logger log, CommonTrustedCertificateSource previous, CommonTrustedCertificateSource next) {
        if (previous == null) {
            return 0;
        }
        List<CertificateToken> current = next.getCertificates();
        int removed = 0;
        for (CertificateToken token : previous.getCertificates()) {
            if (!current.contains(token)) {
                removed++;
                log.warn("Sertifika artik guvenilir degil (yeni listede yok): {}",
                        token.getSubject().getPrettyPrintRFC2253());
            }
        }
        return removed;
    }
}

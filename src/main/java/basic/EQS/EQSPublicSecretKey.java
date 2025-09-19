package basic.EQS;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.io.Serializable;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class EQSPublicSecretKey implements Serializable {
    private EQSPublicKey eqsPublicKey;
    private EQSSecretKey eqsSecretKey;
}

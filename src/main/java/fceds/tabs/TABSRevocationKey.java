package fceds.tabs;

import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.io.Serializable;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class TABSRevocationKey implements Serializable {
    private transient Element sita;
    byte[] sitaByte;

    public void setSita(Element sita) {
        this.sita = sita;
        this.sitaByte = this.sita.toBytes();
    }

}

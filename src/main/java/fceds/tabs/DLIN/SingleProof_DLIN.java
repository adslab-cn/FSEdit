package fceds.tabs.DLIN;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.Setter;

import java.io.Serializable;

@Getter
@Setter
@AllArgsConstructor
public class SingleProof_DLIN implements Serializable {
    transient NewVector c;
    transient NewVector d;
    private NewVector theta;
}

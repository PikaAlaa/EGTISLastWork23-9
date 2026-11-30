import { Children, cloneElement, isValidElement, useId, type ComponentPropsWithRef } from 'react';
import { Button, TableCell, type TableCellProps } from '@mui/material';
import { useTranslation } from 'react-i18next';

/** Clickable console rows identify the record in their first cell. */
export function ConsoleTableRow({ children, onClick, ...props }: ComponentPropsWithRef<'tr'>) {
  const { t } = useTranslation();
  const id = useId();
  if (!onClick) return <tr {...props}>{children}</tr>;

  return (
    <tr {...props} onClick={onClick}>
      {Children.map(children, (cell, index) => {
        if (index !== 0 || !isValidElement<TableCellProps>(cell) || cell.type !== TableCell) return cell;
        return cloneElement(cell, {}, <>
          <div id={id}>{cell.props.children}</div>
          <Button size="small" id={`${id}-action`} aria-labelledby={`${id}-action ${id}`}>
            {t('common.viewDetails')}
          </Button>
        </>);
      })}
    </tr>
  );
}
